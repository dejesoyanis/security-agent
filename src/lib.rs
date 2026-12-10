#![allow(clippy::collapsible_if)]

pub mod agent;
pub mod app;
pub mod domain;
pub mod hash;
pub mod sources;
pub mod store;
pub mod urlcanon;
pub mod web;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const FORMAT_VERSION: i32 = 1;

#[cfg(test)]
mod flow_tests;
