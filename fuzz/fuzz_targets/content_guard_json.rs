#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| podgate::fuzzing::content_guard_json(data));
