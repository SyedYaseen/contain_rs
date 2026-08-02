use crate::err::AppErr::{CustomErr, NixErr};
use nix::errno::Errno;
use std::{fmt::Display, io};

#[derive(Debug)]
pub enum AppErr {
    NixErr(nix::errno::Errno),
    IoErr(std::io::Error),
    CustomErr(String),
}

impl From<Errno> for AppErr {
    fn from(value: Errno) -> Self {
        AppErr::NixErr(value)
    }
}

impl From<io::Error> for AppErr {
    fn from(value: io::Error) -> Self {
        AppErr::IoErr(value)
    }
}

impl Display for AppErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NixErr(e) => write!(f, "{}", e),
            AppErr::IoErr(e) => write!(f, "{}", e),
            CustomErr(e) => write!(f, "{}", e),
        }
    }
}
