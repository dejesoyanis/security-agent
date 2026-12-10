mod facts;
mod signature;
mod watchlist;

pub use facts::{
    ChangeField, FactInput, Facts, ProductLine, VendorExtract, VendorLine, build_facts,
};
pub use signature::{content_signature, diff_facts};
pub use watchlist::{
    Assignment, CpeHit, Observation, Profile, VendorAllow, assign, choose_vendor_url, parse_cpe,
};
