#![no_main]

use libfuzzer_sys::fuzz_target;
use podgate_rule::{Dialect, parse};

fuzz_target!(|text: &str| {
    let _ = parse(text, Dialect::Http);
    let _ = parse(text, Dialect::Tcp);
});
