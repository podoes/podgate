//! A bounded executor for CPU-bound work a middleware does on request data: password hashing for
//! `basic_auth`, rule evaluation for `waf`. One pool per kind of work, so a flood of one cannot
//! starve the other.
//!
//! A job is admitted in three steps, in this order, so a request that cannot be served holds
//! nothing while it waits:
//!
//! 1. The tenant's share: at most half of the workers (and at least one), so one tenant's flood
//!    cannot take them all.
//! 2. A worker permit, waiting at most the pool's `wait`.
//! 3. The tenant's memory charge, when the job needs memory.
//!
//! The returned run guard moves into the blocking closure and frees all three when the work ends,
//! not when the client goes away.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::budget::{BufferGuard, TenantBudget};

/// Why a job was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::middleware) enum Refused {
    /// The tenant holds its share, or no worker came free in time, or the tenant's budget is full
    /// right now. Asking again later may work.
    Busy,
    /// The memory the job needs could never fit in the tenant's budget.
    OverBudget,
}

/// The bounded executor. Cheap to clone; every clone shares the permits.
#[derive(Debug, Clone)]
pub struct BlockingPool {
    inner: Arc<PoolInner>,
}

#[derive(Debug)]
struct PoolInner {
    permits: Arc<Semaphore>,
    /// Most permits one tenant may hold at once.
    per_tenant: usize,
    wait: Duration,
    holding: Mutex<HashMap<Box<str>, usize>>,
    runs: AtomicU64,
}

/// What one job holds: the tenant's share, a worker permit and the tenant's memory charge.
#[derive(Debug)]
pub(in crate::middleware) struct Run {
    pool: Arc<PoolInner>,
    tenant: Box<str>,
    _permit: Option<OwnedSemaphorePermit>,
    _memory: Option<BufferGuard>,
}

impl Drop for Run {
    fn drop(&mut self) {
        let mut holding = self
            .pool
            .holding
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = holding.get_mut(&self.tenant) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                holding.remove(&self.tenant);
            }
        }
    }
}

impl BlockingPool {
    /// A pool of `max` workers; a job waits at most `wait` for one.
    #[must_use]
    pub fn new(max: usize, wait: Duration) -> Self {
        let max = max.max(1);
        Self {
            inner: Arc::new(PoolInner {
                permits: Arc::new(Semaphore::new(max)),
                per_tenant: (max / 2).max(1),
                wait,
                holding: Mutex::new(HashMap::new()),
                runs: AtomicU64::new(0),
            }),
        }
    }

    /// Jobs started since the process began.
    #[must_use]
    pub fn runs(&self) -> u64 {
        self.inner.runs.load(Ordering::Relaxed)
    }

    /// Counts a job as started. Call it once the job is admitted.
    pub(in crate::middleware) fn started(&self) {
        self.inner.runs.fetch_add(1, Ordering::Relaxed);
    }

    /// Takes the tenant's share, a worker and the memory charge, in that order.
    pub(in crate::middleware) async fn admit(
        &self,
        tenant: &str,
        budget: Option<&Arc<TenantBudget>>,
        memory: u64,
    ) -> Result<Run, Refused> {
        {
            let mut holding = self
                .inner
                .holding
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let count = holding.get(tenant).copied().unwrap_or(0);
            if count >= self.inner.per_tenant {
                return Err(Refused::Busy);
            }
            holding.insert(tenant.into(), count + 1);
        }
        let mut run = Run {
            pool: Arc::clone(&self.inner),
            tenant: tenant.into(),
            _permit: None,
            _memory: None,
        };
        let permit = tokio::time::timeout(
            self.inner.wait,
            Arc::clone(&self.inner.permits).acquire_owned(),
        )
        .await
        .map_err(|_| Refused::Busy)?
        .map_err(|_| Refused::Busy)?;
        run._permit = Some(permit);
        if memory > 0
            && let Some(budget) = budget
        {
            run._memory = Some(budget.charge(memory).ok_or(if budget.fits_at_all(memory) {
                Refused::Busy
            } else {
                Refused::OverBudget
            })?);
        }
        Ok(run)
    }
}

impl Default for BlockingPool {
    fn default() -> Self {
        Self::new(
            std::thread::available_parallelism().map_or(1, usize::from),
            Duration::from_secs(1),
        )
    }
}
