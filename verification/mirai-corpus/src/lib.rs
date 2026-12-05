#![cfg_attr(mirai, allow(incomplete_features), feature(generic_const_exprs))]

pub fn divide(value: u64, divisor: u64) -> u64 {
    value / divisor
}

pub fn divide_by_zero(value: u64) -> u64 {
    divide(value, 0)
}

pub fn remainder_by_zero(value: u64) -> u64 {
    value % 0
}

pub fn guarded_divide(value: u64, divisor: u64) -> Option<u64> {
    if divisor == 0 {
        None
    } else {
        Some(value / divisor)
    }
}

pub fn add_one(value: u64) -> u64 {
    value + 1
}

pub fn subtract_one(value: u64) -> u64 {
    value - 1
}

pub fn multiply_two(value: u64) -> u64 {
    value * 2
}

pub fn negate(value: i64) -> i64 {
    -value
}

pub fn shift_left(value: u64, bits: u32) -> u64 {
    value << bits
}

pub fn checked_add(value: u64) -> Option<u64> {
    value.checked_add(1)
}

pub fn truncating_cast(value: u64) -> u8 {
    value as u8
}

pub fn index(values: &[u8], index: usize) -> u8 {
    values[index]
}

pub fn guarded_index(values: &[u8], index: usize) -> Option<u8> {
    values.get(index).copied()
}

pub fn unwrap_none() -> u64 {
    Option::<u64>::None.unwrap()
}

pub fn unreachable_division(value: u64) -> u64 {
    if value == 0 && value == u64::MAX {
        divide(value, 0)
    } else {
        value
    }
}

#[macro_use]
extern crate mirai_annotations;

#[cfg(mirai)]
use mirai_annotations::{TagPropagation, TagPropagationSet, TAG_PROPAGATION_ALL};

#[cfg(mirai)]
struct UntrustedKind<const MASK: TagPropagationSet> {}

#[cfg(mirai)]
const UNTRUSTED_MASK: TagPropagationSet =
    tag_propagation_set!(TagPropagation::Equals, TagPropagation::Ne);

#[cfg(mirai)]
type Untrusted = UntrustedKind<UNTRUSTED_MASK>;

#[cfg(not(mirai))]
type Untrusted = ();

pub fn tainted_input(value: u64) -> u64 {
    add_tag!(&value, Untrusted);
    value
}

pub fn trusted_sink(value: u64) -> u64 {
    precondition!(does_not_have_tag!(&value, Untrusted));
    value
}

pub fn tainted_to_sink(value: u64) -> u64 {
    trusted_sink(tainted_input(value))
}

pub fn clean_to_sink() -> u64 {
    trusted_sink(0)
}

#[cfg(mirai)]
struct ConstantTimeTaintKind<const MASK: TagPropagationSet> {}

#[cfg(mirai)]
type Secret = ConstantTimeTaintKind<{ TAG_PROPAGATION_ALL }>;

#[cfg(not(mirai))]
type Secret = ();

pub fn secret_branch(secret: i32) -> i32 {
    precondition!(has_tag!(&secret, Secret));
    if secret ^ 99991 > 5 {
        0
    } else {
        1
    }
}
