use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Machine {
    X86,
    X64,
    Arm64,
}
impl Machine {
    pub fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Symbol {
    Name(String),
    Ordinal(u16),
}
impl Symbol {
    pub fn label(&self) -> String {
        match self {
            Self::Name(n) => n.clone(),
            Self::Ordinal(n) => format!("#{n}"),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ImportKind {
    Normal,
    Delay,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Import {
    pub module: String,
    pub kind: ImportKind,
    pub symbols: Vec<Symbol>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExportTarget {
    Address,
    Forward { module: String, symbol: Symbol },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Image {
    pub machine: Machine,
    pub is_dll: bool,
    pub managed: bool,
    pub imports: Vec<Import>,
    pub exports: BTreeMap<Symbol, ExportTarget>,
}
