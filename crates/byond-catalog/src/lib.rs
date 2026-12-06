//! Platform recipe catalogs.
//!
//! Catalog order is significant: `Anchor::From` can only use earlier results.

#[cfg(feature = "catalog-linux")]
pub mod linux;
#[cfg(feature = "catalog-windows")]
pub mod windows;
