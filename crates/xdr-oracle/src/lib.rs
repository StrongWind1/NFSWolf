//! An XDR-language interpreter: the reference the conformance tests check against.
//!
//! The NFS RFCs publish their wire formats in the XDR language (RFC 4506
//! sec. 6). Each protocol crate keeps those definitions under its `tests/xdr/`
//! directory, taken from the RFC text. This crate parses them and can then,
//! for any type an RFC names, produce a valid encoded value and decode one
//! strictly.
//!
//! That makes it a reference that shares nothing with the protocol crates'
//! hand-written codecs. A test asks it for an encoded `READDIRPLUS3res` and
//! checks what the crate decodes field by field, or builds a `WRITE3args` from
//! the generated field values and checks that the crate's bytes are the
//! reference's bytes. A field the crate encodes in the wrong order, at the
//! wrong width, or not at all shows up as a mismatch at a named RFC field path.
//!
//! Every generated leaf is derived from a hash of its own field path, so two
//! fields never share a value by accident and a swap cannot go unnoticed.
//!
//! Test support only: the crate is not published, and the protocol crates
//! depend on it as a development dependency.

#![allow(
    unused_qualifications,
    missing_docs,
    missing_debug_implementations,
    missing_copy_implementations,
    unused_results,
    unreachable_pub,
    single_use_lifetimes,
    trivial_casts,
    trivial_numeric_casts,
    elided_lifetimes_in_paths,
    variant_size_differences,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::cargo,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::missing_asserts_for_indexing,
    reason = "test support, panicking on any malformed input by design -- lints suppressed as for the integration tests that use it"
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

// ---------------------------------------------------------------------------
// Type model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Base {
    I32,
    U32,
    I64,
    U64,
    Bool,
    Opaque,
    Str,
    Void,
    Named(String),
    /// `struct { ... }` written in place as a declaration's type
    /// (RFC 4506 sec. 6.3, `struct-type-spec`): the fields, with no name.
    Struct(Vec<Decl>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    Plain,
    Fixed(usize),
    Var(Option<usize>),
    Optional,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decl {
    pub base: Base,
    pub name: String,
    pub shape: Shape,
}

#[derive(Clone, Debug)]
pub enum TypeDef {
    Enum(Vec<(String, i64)>),
    Struct(Vec<Decl>),
    Union { disc: Decl, cases: Vec<(Vec<i64>, Decl)>, default: Option<Decl> },
    Alias(Decl),
}

/// One procedure of an RPC program's table (RFC 5531 sec. 12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Procedure {
    pub program: u32,
    pub version: u32,
    pub number: u32,
    pub name: String,
    /// The argument type's name, or `void`.
    pub arg: String,
    /// The result type's name, or `void`.
    pub res: String,
}

#[derive(Default)]
pub struct Spec {
    consts: HashMap<String, i128>,
    types: HashMap<String, TypeDef>,
    procedures: Vec<Procedure>,
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/// A decoded or generated XDR value. Self-describing enough to encode without
/// the type: widths and fixed-versus-counted are carried by the variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    U32(u32),
    U64(u64),
    Bool(bool),
    /// `opaque x[n]`.
    Fixed(Vec<u8>),
    /// `opaque x<>` or `string x<>`.
    Var(Vec<u8>),
    /// `T x<>`: a count, then the elements.
    Array(Vec<Value>),
    /// `T x[n]`: the elements alone.
    FixedArray(Vec<Value>),
    /// `T *x`.
    Opt(Option<Box<Value>>),
    Struct(Vec<(String, Value)>),
    Union {
        disc_name: String,
        disc: u32,
        arm: Option<(String, Box<Value>)>,
    },
    Void,
}

/// One scalar in the flattened view of a [`Value`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Leaf {
    Num(u64),
    Bytes(Vec<u8>),
}

impl Value {
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::U32(v) => out.extend_from_slice(&v.to_be_bytes()),
            Self::U64(v) => out.extend_from_slice(&v.to_be_bytes()),
            Self::Bool(b) => out.extend_from_slice(&u32::from(*b).to_be_bytes()),
            Self::Fixed(bytes) => {
                out.extend_from_slice(bytes);
                pad(out, bytes.len());
            },
            Self::Var(bytes) => {
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(bytes);
                pad(out, bytes.len());
            },
            Self::Array(items) => {
                out.extend_from_slice(&(items.len() as u32).to_be_bytes());
                for item in items {
                    item.encode(out);
                }
            },
            Self::FixedArray(items) => {
                for item in items {
                    item.encode(out);
                }
            },
            Self::Opt(None) => out.extend_from_slice(&0u32.to_be_bytes()),
            Self::Opt(Some(v)) => {
                out.extend_from_slice(&1u32.to_be_bytes());
                v.encode(out);
            },
            Self::Struct(fields) => {
                for (_, v) in fields {
                    v.encode(out);
                }
            },
            Self::Union { disc, arm, .. } => {
                out.extend_from_slice(&disc.to_be_bytes());
                if let Some((_, v)) = arm {
                    v.encode(out);
                }
            },
            Self::Void => {},
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// Flatten into `path -> scalar`. Counted arrays add `path.#` (the count)
    /// and optionals add `path.?` (0 or 1).
    pub fn flatten(&self, path: &str, out: &mut BTreeMap<String, Leaf>) {
        match self {
            Self::U32(v) => drop(out.insert(path.to_owned(), Leaf::Num(u64::from(*v)))),
            Self::U64(v) => drop(out.insert(path.to_owned(), Leaf::Num(*v))),
            Self::Bool(b) => drop(out.insert(path.to_owned(), Leaf::Num(u64::from(*b)))),
            Self::Fixed(bytes) | Self::Var(bytes) => drop(out.insert(path.to_owned(), Leaf::Bytes(bytes.clone()))),
            Self::Array(items) => {
                out.insert(format!("{path}.#"), Leaf::Num(items.len() as u64));
                for (i, item) in items.iter().enumerate() {
                    item.flatten(&format!("{path}[{i}]"), out);
                }
            },
            Self::FixedArray(items) => {
                for (i, item) in items.iter().enumerate() {
                    item.flatten(&format!("{path}[{i}]"), out);
                }
            },
            Self::Opt(v) => {
                out.insert(format!("{path}.?"), Leaf::Num(u64::from(v.is_some())));
                if let Some(v) = v {
                    v.flatten(path, out);
                }
            },
            Self::Struct(fields) => {
                for (name, v) in fields {
                    v.flatten(&join(path, name), out);
                }
            },
            Self::Union { disc_name, disc, arm } => {
                out.insert(join(path, disc_name), Leaf::Num(u64::from(*disc)));
                if let Some((name, v)) = arm {
                    v.flatten(&join(path, name), out);
                }
            },
            Self::Void => {},
        }
    }
}

fn pad(out: &mut Vec<u8>, len: usize) {
    out.resize(out.len() + (4 - len % 4) % 4, 0);
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() { name.to_owned() } else { format!("{path}.{name}") }
}

/// FNV-1a over the field path: the source of every generated scalar.
fn fnv(path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // One more round so short paths still spread across the high bits.
    h ^ (h >> 29)
}

// ---------------------------------------------------------------------------
// Parsing the XDR language
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Num(i128),
    Punct(char),
}

fn lex(src: &str) -> Vec<Tok> {
    // `%` lines are pass-through for rpcgen's C output, not XDR.
    let mut text = String::new();
    for line in src.lines() {
        if !line.trim_start().starts_with('%') {
            text.push_str(line);
        }
        text.push('\n');
    }
    // Comments do not nest.
    let mut clean = String::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("/*") {
        clean.push_str(&rest[..start]);
        clean.push(' ');
        match rest[start + 2..].find("*/") {
            Some(end) => rest = &rest[start + 2 + end + 2..],
            None => {
                rest = "";
                break;
            },
        }
    }
    clean.push_str(rest);

    let chars: Vec<char> = clean.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            toks.push(Tok::Ident(chars[start..i].iter().collect()));
        } else if c.is_ascii_digit() || (c == '-' && chars.get(i + 1).is_some_and(char::is_ascii_digit)) {
            let start = i;
            i += 1;
            while i < chars.len() && chars[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let lit: String = chars[start..i].iter().collect();
            toks.push(Tok::Num(parse_num(&lit)));
        } else {
            toks.push(Tok::Punct(c));
            i += 1;
        }
    }
    toks
}

fn parse_num(lit: &str) -> i128 {
    let (neg, body) = lit.strip_prefix('-').map_or((false, lit), |b| (true, b));
    let v = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16)
    } else if body.len() > 1 && body.starts_with('0') {
        i128::from_str_radix(&body[1..], 8)
    } else {
        body.parse::<i128>()
    }
    .unwrap_or_else(|e| panic!("bad XDR number {lit:?}: {e}"));
    if neg { -v } else { v }
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
    spec: &'a mut Spec,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Tok {
        let t = self.toks.get(self.pos).cloned().unwrap_or_else(|| panic!("XDR ended unexpectedly"));
        self.pos += 1;
        t
    }

    fn ident(&mut self) -> String {
        match self.next() {
            Tok::Ident(s) => s,
            other => panic!("expected an identifier, found {other:?} at token {}", self.pos),
        }
    }

    fn punct(&mut self, c: char) {
        let t = self.next();
        assert!(t == Tok::Punct(c), "expected {c:?}, found {t:?} at token {} (after {:?})", self.pos, &self.toks[self.pos.saturating_sub(6)..self.pos]);
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(&Tok::Punct(c)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn value(&mut self) -> i128 {
        match self.next() {
            Tok::Num(n) => n,
            Tok::Ident(name) => self.spec.constant(&name),
            other => panic!("expected a value, found {other:?}"),
        }
    }

    fn definitions(&mut self) {
        while self.peek().is_some() {
            let kw = self.ident();
            match kw.as_str() {
                "const" => {
                    let name = self.ident();
                    self.punct('=');
                    let v = self.value();
                    self.punct(';');
                    self.spec.consts.insert(name, v);
                },
                "typedef" => {
                    let decl = self.declaration();
                    self.punct(';');
                    let name = decl.name.clone();
                    self.spec.types.insert(name, TypeDef::Alias(decl));
                },
                "enum" => {
                    let name = self.ident();
                    self.punct('{');
                    let mut members = Vec::new();
                    while !self.eat('}') {
                        let member = self.ident();
                        self.punct('=');
                        let v = self.value();
                        // RFC 8154's enum drops one comma and adds a trailing
                        // one, so separators are optional here.
                        let _ = self.eat(',');
                        self.spec.consts.insert(member.clone(), v);
                        members.push((member, v as i64));
                    }
                    self.punct(';');
                    self.spec.types.insert(name, TypeDef::Enum(members));
                },
                "struct" => {
                    let name = self.ident();
                    self.punct('{');
                    let fields = self.struct_body();
                    self.punct(';');
                    self.spec.types.insert(name, TypeDef::Struct(fields));
                },
                "union" => {
                    let name = self.ident();
                    assert_eq!(self.ident(), "switch");
                    self.punct('(');
                    let disc = self.declaration();
                    self.punct(')');
                    self.punct('{');
                    let mut cases = Vec::new();
                    let mut default = None;
                    while !self.eat('}') {
                        let mut labels = Vec::new();
                        let mut is_default = false;
                        loop {
                            match self.peek() {
                                Some(Tok::Ident(k)) if k == "case" => {
                                    self.pos += 1;
                                    labels.push(self.value() as i64);
                                    self.punct(':');
                                },
                                Some(Tok::Ident(k)) if k == "default" => {
                                    self.pos += 1;
                                    self.punct(':');
                                    is_default = true;
                                },
                                _ => break,
                            }
                        }
                        let arm = self.declaration();
                        self.punct(';');
                        if is_default {
                            default = Some(arm.clone());
                        }
                        if !labels.is_empty() {
                            cases.push((labels, arm));
                        }
                    }
                    self.punct(';');
                    self.spec.types.insert(name, TypeDef::Union { disc, cases, default });
                },
                "program" => {
                    // The procedure table: not a data type, but the one place
                    // the RFC ties a procedure number to its argument and
                    // result types.
                    let _program_name = self.ident();
                    self.punct('{');
                    let mut versions = Vec::new();
                    while !self.eat('}') {
                        assert_eq!(self.ident(), "version");
                        let _version_name = self.ident();
                        self.punct('{');
                        let mut procs = Vec::new();
                        while !self.eat('}') {
                            // `result name(argument) = number;`: the name is
                            // the identifier before the parenthesis.
                            let mut idents = vec![self.ident()];
                            while !self.eat('(') {
                                idents.push(self.ident());
                            }
                            let name = idents.pop().expect("a procedure name");
                            let mut arg = Vec::new();
                            while !self.eat(')') {
                                arg.push(self.ident());
                            }
                            self.punct('=');
                            let number = self.value() as u32;
                            self.punct(';');
                            procs.push((name, number, arg.join(" "), idents.join(" ")));
                        }
                        self.punct('=');
                        let version = self.value() as u32;
                        self.punct(';');
                        versions.push((version, procs));
                    }
                    self.punct('=');
                    let program = self.value() as u32;
                    self.punct(';');
                    for (version, procs) in versions {
                        for (name, number, arg, res) in procs {
                            self.spec.procedures.push(Procedure { program, version, number, name, arg, res });
                        }
                    }
                },
                other => panic!("unexpected XDR keyword {other:?} at token {}", self.pos),
            }
        }
    }

    /// The declarations of a structure, after its opening brace and through
    /// its closing one.
    fn struct_body(&mut self) -> Vec<Decl> {
        let mut fields = Vec::new();
        while !self.eat('}') {
            fields.push(self.declaration());
            self.punct(';');
        }
        fields
    }

    fn declaration(&mut self) -> Decl {
        let mut first = self.ident();
        // `struct { ... } diropok;` (RFC 1094 sec. 2.3.11): a structure
        // written in place as the declaration's type, which RFC 4506
        // sec. 6.3 allows wherever a type may be named.
        let base = if first == "struct" && self.eat('{') {
            Base::Struct(self.struct_body())
        } else {
            // `typedef struct mountbody *mountlist;` (RFC 1813 sec. 5.2.2):
            // the keyword adds nothing to a reference to a named type.
            if first == "struct" {
                first = self.ident();
            }
            match first.as_str() {
                "void" => return Decl { base: Base::Void, name: String::new(), shape: Shape::Plain },
                "opaque" => Base::Opaque,
                "string" => Base::Str,
                // `long` is the 32-bit integer of RFC 1014, which RFC 1813
                // still writes; RFC 4506 spells it `int`.
                "unsigned" => match self.ident().as_str() {
                    "int" | "long" => Base::U32,
                    "hyper" => Base::U64,
                    other => panic!("unsigned {other}"),
                },
                "int" | "long" | "int32_t" => Base::I32,
                "uint32_t" => Base::U32,
                "hyper" | "int64_t" => Base::I64,
                "uint64_t" => Base::U64,
                "bool" => Base::Bool,
                _ => Base::Named(first),
            }
        };
        if self.eat('*') {
            return Decl { base, name: self.ident(), shape: Shape::Optional };
        }
        let name = self.ident();
        let shape = if self.eat('[') {
            let n = self.value() as usize;
            self.punct(']');
            Shape::Fixed(n)
        } else if self.eat('<') {
            if self.eat('>') {
                Shape::Var(None)
            } else {
                let n = self.value() as usize;
                self.punct('>');
                Shape::Var(Some(n))
            }
        } else {
            Shape::Plain
        };
        Decl { base, name, shape }
    }
}

impl Spec {
    pub fn load(&mut self, src: &str) {
        let toks = lex(src);
        Parser { toks: &toks, pos: 0, spec: self }.definitions();
    }

    pub fn constant(&self, name: &str) -> i128 {
        match name {
            "TRUE" => 1,
            "FALSE" => 0,
            _ => *self.consts.get(name).unwrap_or_else(|| panic!("XDR constant {name} is not defined")),
        }
    }

    /// Every procedure of every `program` block loaded, in declaration order.
    pub fn procedures(&self) -> &[Procedure] {
        &self.procedures
    }

    pub fn has_type(&self, name: &str) -> bool {
        self.types.contains_key(name)
    }

    /// Every case label of union `name`, in declaration order.
    pub fn union_labels(&self, name: &str) -> Vec<i64> {
        match self.typedef(name) {
            TypeDef::Union { cases, .. } => cases.iter().flat_map(|(labels, _)| labels.iter().copied()).collect(),
            _ => panic!("{name} is not a union"),
        }
    }

    /// The name of the member of enum `name` whose value is `value`.
    pub fn enum_name(&self, name: &str, value: i64) -> Option<String> {
        match self.typedef(name) {
            TypeDef::Enum(members) => members.iter().find(|&&(_, v)| v == value).map(|(n, _)| n.clone()),
            _ => panic!("{name} is not an enum"),
        }
    }

    /// Every member of enum `name`, as (name, value).
    pub fn enum_members(&self, name: &str) -> Vec<(String, i64)> {
        match self.typedef(name) {
            TypeDef::Enum(members) => members.clone(),
            _ => panic!("{name} is not an enum"),
        }
    }

    /// The definition of `name`.
    pub fn typedef(&self, name: &str) -> &TypeDef {
        self.types.get(name).unwrap_or_else(|| panic!("XDR type {name} is not defined"))
    }

    /// Every type a definition refers to that no loaded file defines. Empty
    /// for a complete specification.
    pub fn unresolved_types(&self) -> BTreeSet<String> {
        let mut missing = BTreeSet::new();
        let mut check = |d: &Decl| self.unresolved_in(d, &mut missing);
        for def in self.types.values() {
            match def {
                TypeDef::Enum(_) => {},
                TypeDef::Struct(fields) => fields.iter().for_each(&mut check),
                TypeDef::Union { disc, cases, default } => {
                    check(disc);
                    cases.iter().for_each(|(_, arm)| check(arm));
                    default.iter().for_each(&mut check);
                },
                TypeDef::Alias(d) => check(d),
            }
        }
        missing
    }

    /// The undefined types `decl` names, an anonymous structure's fields
    /// included.
    fn unresolved_in(&self, decl: &Decl, missing: &mut BTreeSet<String>) {
        match &decl.base {
            Base::Named(n) if !self.has_type(n) => drop(missing.insert(n.clone())),
            Base::Struct(fields) => fields.iter().for_each(|f| self.unresolved_in(f, missing)),
            _ => {},
        }
    }

    /// Add a member to enum `ty`: an extension a later RFC gives in prose.
    pub fn add_enum_member(&mut self, ty: &str, member: &str, value: i64) {
        self.consts.insert(member.to_owned(), i128::from(value));
        match self.types.get_mut(ty) {
            Some(TypeDef::Enum(members)) => members.push((member.to_owned(), value)),
            _ => panic!("{ty} is not an enum"),
        }
    }

    /// Add a case to union `ty`: an extension a later RFC gives in prose.
    pub fn add_union_case(&mut self, ty: &str, label: &str, arm_type: &str, arm_name: &str) {
        let value = self.constant(label) as i64;
        let arm = if arm_type == "void" { Decl { base: Base::Void, name: String::new(), shape: Shape::Plain } } else { Decl { base: Base::Named(arm_type.to_owned()), name: arm_name.to_owned(), shape: Shape::Plain } };
        match self.types.get_mut(ty) {
            Some(TypeDef::Union { cases, .. }) => cases.push((vec![value], arm)),
            _ => panic!("{ty} is not a union"),
        }
    }

    // -----------------------------------------------------------------------
    // Generation
    // -----------------------------------------------------------------------

    /// A valid value of `type_name`, every leaf derived from its field path.
    ///
    /// `choices` steers what the path hash cannot: `("a.b", "NAME")` picks a
    /// union arm or enum member, `("a.b", "=7")` forces a number,
    /// `("a.b.#", "0")` an element count, `("a.b.?", "0")` leaves an optional
    /// out, and `("a.b", "hex:..")` or `("a.b", "str:..")` sets opaque bytes.
    pub fn generate(&self, type_name: &str, choices: &[(&str, &str)]) -> Vector<'_> {
        let map: HashMap<String, String> = choices.iter().map(|&(k, v)| (k.to_owned(), v.to_owned())).collect();
        let used = RefCell::new(BTreeSet::new());
        let g = Gen { spec: self, choices: &map, used: &used, stack: RefCell::new(Vec::new()) };
        let value = g.base(&Base::Named(type_name.to_owned()), "");
        let unused: Vec<&String> = map.keys().filter(|k| !used.borrow().contains(*k)).collect();
        assert!(unused.is_empty(), "{type_name}: choices that matched no field: {unused:?}");
        Vector::new(self, type_name, value)
    }

    // -----------------------------------------------------------------------
    // Strict decoding
    // -----------------------------------------------------------------------

    /// Decode `bytes` as `type_name`, rejecting anything RFC 4506 forbids:
    /// trailing bytes, non-zero padding, a bool other than 0 or 1, an enum
    /// value the type does not list, a union arm it does not define, a length
    /// over the declared bound.
    pub fn decode(&self, type_name: &str, bytes: &[u8]) -> Result<Value, String> {
        let mut cur = Cur { buf: bytes, pos: 0 };
        let v = self.dec_base(&Base::Named(type_name.to_owned()), &mut cur, type_name)?;
        if cur.pos != bytes.len() {
            return Err(format!("{type_name}: {} trailing bytes after the value", bytes.len() - cur.pos));
        }
        Ok(v)
    }

    fn dec_decl(&self, decl: &Decl, cur: &mut Cur<'_>, path: &str) -> Result<Value, String> {
        match &decl.shape {
            Shape::Plain => self.dec_base(&decl.base, cur, path),
            Shape::Fixed(n) => {
                if decl.base == Base::Opaque {
                    Ok(Value::Fixed(cur.bytes(*n, path)?))
                } else {
                    (0..*n).map(|i| self.dec_base(&decl.base, cur, &format!("{path}[{i}]"))).collect::<Result<_, _>>().map(Value::FixedArray)
                }
            },
            Shape::Var(max) => {
                let len = cur.u32(path)? as usize;
                if max.is_some_and(|m| len > m) {
                    return Err(format!("{path}: length {len} exceeds the declared bound {max:?}"));
                }
                if matches!(decl.base, Base::Opaque | Base::Str) { Ok(Value::Var(cur.bytes(len, path)?)) } else { (0..len).map(|i| self.dec_base(&decl.base, cur, &format!("{path}[{i}]"))).collect::<Result<_, _>>().map(Value::Array) }
            },
            Shape::Optional => match cur.u32(path)? {
                0 => Ok(Value::Opt(None)),
                1 => Ok(Value::Opt(Some(Box::new(self.dec_base(&decl.base, cur, path)?)))),
                other => Err(format!("{path}: optional-data flag is {other}, not 0 or 1")),
            },
        }
    }

    fn dec_struct(&self, fields: &[Decl], cur: &mut Cur<'_>, path: &str) -> Result<Value, String> {
        let mut out = Vec::with_capacity(fields.len());
        for f in fields {
            out.push((f.name.clone(), self.dec_decl(f, cur, &join(path, &f.name))?));
        }
        Ok(Value::Struct(out))
    }

    fn dec_base(&self, base: &Base, cur: &mut Cur<'_>, path: &str) -> Result<Value, String> {
        match base {
            Base::I32 | Base::U32 => Ok(Value::U32(cur.u32(path)?)),
            Base::I64 | Base::U64 => Ok(Value::U64(cur.u64(path)?)),
            Base::Bool => match cur.u32(path)? {
                0 => Ok(Value::Bool(false)),
                1 => Ok(Value::Bool(true)),
                other => Err(format!("{path}: bool is {other}, not 0 or 1")),
            },
            Base::Void => Ok(Value::Void),
            Base::Opaque | Base::Str => Err(format!("{path}: bare opaque/string without a length form")),
            Base::Struct(fields) => self.dec_struct(fields, cur, path),
            Base::Named(name) => match self.typedef(name) {
                TypeDef::Enum(members) => {
                    let v = cur.u32(path)?;
                    if members.iter().any(|&(_, m)| m as u32 == v) { Ok(Value::U32(v)) } else { Err(format!("{path}: {v} is not a member of enum {name}")) }
                },
                TypeDef::Struct(fields) => self.dec_struct(fields, cur, path),
                TypeDef::Union { disc, cases, default } => {
                    let dpath = join(path, &disc.name);
                    let dv = match self.dec_base(&disc.base, cur, &dpath)? {
                        Value::U32(v) => v,
                        Value::Bool(b) => u32::from(b),
                        other => return Err(format!("{dpath}: discriminant decoded as {other:?}")),
                    };
                    let arm = cases.iter().find(|(labels, _)| labels.iter().any(|&l| l as u32 == dv)).map(|(_, arm)| arm).or(default.as_ref()).ok_or_else(|| format!("{dpath}: {dv} selects no arm of union {name}"))?;
                    let arm_value = if arm.base == Base::Void { None } else { Some((arm.name.clone(), Box::new(self.dec_decl(arm, cur, &join(path, &arm.name))?))) };
                    Ok(Value::Union { disc_name: disc.name.clone(), disc: dv, arm: arm_value })
                },
                TypeDef::Alias(decl) => self.dec_decl(decl, cur, path),
            },
        }
    }
}

struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Cur<'_> {
    fn take(&mut self, n: usize, path: &str) -> Result<&[u8], String> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.buf.len()).ok_or_else(|| format!("{path}: needs {n} bytes at offset {}, only {} left", self.pos, self.buf.len() - self.pos))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u32(&mut self, path: &str) -> Result<u32, String> {
        let b = self.take(4, path)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self, path: &str) -> Result<u64, String> {
        let b = self.take(8, path)?;
        Ok(u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn bytes(&mut self, n: usize, path: &str) -> Result<Vec<u8>, String> {
        let data = self.take(n, path)?.to_vec();
        let padding = self.take((4 - n % 4) % 4, path)?;
        if padding.iter().any(|&b| b != 0) {
            return Err(format!("{path}: padding after {n} opaque bytes is not zero"));
        }
        Ok(data)
    }
}

struct Gen<'a> {
    spec: &'a Spec,
    choices: &'a HashMap<String, String>,
    used: &'a RefCell<BTreeSet<String>>,
    /// Named types being generated, to bound self-referential optionals
    /// (the `entry4 *nextentry` chain of READDIR).
    stack: RefCell<Vec<String>>,
}

impl Gen<'_> {
    fn choice(&self, path: &str) -> Option<&str> {
        let c = self.choices.get(path)?;
        self.used.borrow_mut().insert(path.to_owned());
        Some(c.as_str())
    }

    /// A choice read as a number: `=7`, `7`, `0x7`, or a constant's name.
    fn number(&self, text: &str) -> u64 {
        let t = text.strip_prefix('=').unwrap_or(text);
        if t.chars().next().is_some_and(|c| c.is_ascii_digit()) { parse_num(t) as u64 } else { self.spec.constant(t) as u64 }
    }

    fn last_segment(path: &str) -> &str {
        path.rsplit('.').next().unwrap_or(path)
    }

    fn decl(&self, decl: &Decl, path: &str) -> Value {
        match &decl.shape {
            Shape::Plain => self.base(&decl.base, path),
            Shape::Fixed(n) => {
                if decl.base == Base::Opaque {
                    if let Some(c) = self.choice(path) {
                        let bytes = parse_bytes(c);
                        assert_eq!(bytes.len(), *n, "{path}: fixed opaque needs {n} bytes");
                        return Value::Fixed(bytes);
                    }
                    let mut state = fnv(path);
                    Value::Fixed(
                        (0..*n)
                            .map(|_| {
                                state ^= state << 13;
                                state ^= state >> 7;
                                state ^= state << 17;
                                (state & 0xff) as u8
                            })
                            .collect(),
                    )
                } else {
                    Value::FixedArray((0..*n).map(|i| self.base(&decl.base, &format!("{path}[{i}]"))).collect())
                }
            },
            Shape::Var(max) => {
                if matches!(decl.base, Base::Opaque | Base::Str) {
                    let mut bytes = self.choice(path).map_or_else(|| Self::last_segment(path).as_bytes().to_vec(), parse_bytes);
                    if let Some(m) = max {
                        bytes.truncate(*m);
                    }
                    Value::Var(bytes)
                } else {
                    let count = self.choice(&format!("{path}.#")).map_or(2, |c| self.number(c) as usize);
                    let count = max.map_or(count, |m| count.min(m));
                    Value::Array((0..count).map(|i| self.base(&decl.base, &format!("{path}[{i}]"))).collect())
                }
            },
            Shape::Optional => {
                let depth = match &decl.base {
                    Base::Named(n) => self.stack.borrow().iter().filter(|s| *s == n).count(),
                    _ => 0,
                };
                let present = self.choice(&format!("{path}.?")).map_or(depth < 2, |c| c != "0");
                Value::Opt(present.then(|| Box::new(self.base(&decl.base, path))))
            },
        }
    }

    fn base(&self, base: &Base, path: &str) -> Value {
        let h = fnv(path);
        match base {
            Base::I32 => Value::U32(self.choice(path).map_or((h as u32) & 0x7fff_ffff, |c| self.number(c) as u32)),
            Base::U32 => Value::U32(self.choice(path).map_or(h as u32, |c| self.number(c) as u32)),
            Base::I64 => Value::U64(self.choice(path).map_or(h & 0x7fff_ffff_ffff_ffff, |c| self.number(c))),
            Base::U64 => Value::U64(self.choice(path).map_or(h, |c| self.number(c))),
            Base::Bool => Value::Bool(self.choice(path).map_or(h & 1 == 1, |c| self.number(c) != 0)),
            Base::Void => Value::Void,
            Base::Opaque | Base::Str => panic!("{path}: bare opaque/string without a length form"),
            Base::Struct(fields) => self.fields(fields, path),
            Base::Named(name) => {
                self.stack.borrow_mut().push(name.clone());
                let v = self.named(name, path, h);
                self.stack.borrow_mut().pop();
                v
            },
        }
    }

    /// A structure's fields, each at `path.field`.
    fn fields(&self, fields: &[Decl], path: &str) -> Value {
        Value::Struct(fields.iter().map(|f| (f.name.clone(), self.decl(f, &join(path, &f.name)))).collect())
    }

    fn named(&self, name: &str, path: &str, h: u64) -> Value {
        match self.spec.typedef(name) {
            TypeDef::Enum(members) => {
                let v = self.choice(path).map_or_else(|| members[(h % members.len() as u64) as usize].1 as u32, |c| self.number(c) as u32);
                Value::U32(v)
            },
            TypeDef::Struct(fields) => {
                // An fattr4 is a bitmap plus the values it lists, concatenated
                // in an opaque. Independent random halves would not be a
                // well-formed attribute set, so the default is the empty set;
                // tests that want attributes set both halves through choices.
                if name == "fattr4" && !self.choices.keys().any(|k| k.starts_with(&join(path, "attr"))) {
                    return Value::Struct(vec![("attrmask".to_owned(), Value::Array(Vec::new())), ("attr_vals".to_owned(), Value::Var(Vec::new()))]);
                }
                self.fields(fields, path)
            },
            TypeDef::Union { disc, cases, default } => {
                let dpath = join(path, &disc.name);
                let dv = match self.choice(&dpath) {
                    Some(c) => self.number(c) as u32,
                    None => cases.first().map_or(0, |(labels, _)| labels[0] as u32),
                };
                let arm = cases.iter().find(|(labels, _)| labels.iter().any(|&l| l as u32 == dv)).map(|(_, arm)| arm).or(default.as_ref()).unwrap_or_else(|| panic!("{dpath}: {dv} selects no arm of union {name}"));
                let arm_value = (arm.base != Base::Void).then(|| (arm.name.clone(), Box::new(self.decl(arm, &join(path, &arm.name)))));
                Value::Union { disc_name: disc.name.clone(), disc: dv, arm: arm_value }
            },
            TypeDef::Alias(decl) => self.decl(decl, path),
        }
    }
}

fn parse_bytes(choice: &str) -> Vec<u8> {
    if let Some(hex) = choice.strip_prefix("hex:") {
        assert!(hex.len() % 2 == 0, "odd-length hex choice");
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    } else if let Some(s) = choice.strip_prefix("str:") {
        s.as_bytes().to_vec()
    } else {
        panic!("opaque choice {choice:?} must start with hex: or str:")
    }
}

// ---------------------------------------------------------------------------
// Test vectors
// ---------------------------------------------------------------------------

/// A generated value, its encoding, and its leaves by RFC field path.
///
/// Reading a leaf marks it used; [`Vector::finish`] fails if any were never
/// read, so a test cannot pass while ignoring a field the RFC defines.
pub struct Vector<'s> {
    spec: &'s Spec,
    pub type_name: String,
    pub value: Value,
    pub bytes: Vec<u8>,
    leaves: BTreeMap<String, Leaf>,
    used: RefCell<BTreeSet<String>>,
}

impl<'s> Vector<'s> {
    fn new(spec: &'s Spec, type_name: &str, value: Value) -> Self {
        let mut leaves = BTreeMap::new();
        value.flatten("", &mut leaves);
        let bytes = value.to_bytes();
        Self { spec, type_name: type_name.to_owned(), value, bytes, leaves, used: RefCell::new(BTreeSet::new()) }
    }

    fn leaf(&self, path: &str) -> &Leaf {
        self.used.borrow_mut().insert(path.to_owned());
        self.leaves.get(path).unwrap_or_else(|| panic!("{}: no field at {path:?}; fields are {:#?}", self.type_name, self.leaves.keys().collect::<Vec<_>>()))
    }

    pub fn u64(&self, path: &str) -> u64 {
        match self.leaf(path) {
            Leaf::Num(n) => *n,
            Leaf::Bytes(_) => panic!("{path} is opaque, not a number"),
        }
    }

    pub fn u32(&self, path: &str) -> u32 {
        u32::try_from(self.u64(path)).unwrap_or_else(|_| panic!("{path} does not fit in 32 bits"))
    }

    pub fn i64(&self, path: &str) -> i64 {
        self.u64(path) as i64
    }

    pub fn bool(&self, path: &str) -> bool {
        self.u64(path) != 0
    }

    pub fn bytes(&self, path: &str) -> Vec<u8> {
        match self.leaf(path) {
            Leaf::Bytes(b) => b.clone(),
            Leaf::Num(_) => panic!("{path} is a number, not opaque"),
        }
    }

    pub fn fixed<const N: usize>(&self, path: &str) -> [u8; N] {
        self.bytes(path).try_into().unwrap_or_else(|b: Vec<u8>| panic!("{path} is {} bytes, not {N}", b.len()))
    }

    pub fn string(&self, path: &str) -> String {
        String::from_utf8(self.bytes(path)).unwrap_or_else(|_| panic!("{path} is not UTF-8"))
    }

    /// Element count of the counted array at `path`.
    pub fn len(&self, path: &str) -> usize {
        self.u64(&format!("{path}.#")) as usize
    }

    /// Whether the optional at `path` is present.
    pub fn present(&self, path: &str) -> bool {
        self.u64(&format!("{path}.?")) != 0
    }

    /// The counted array of 32-bit words at `path` (a `bitmap4`, typically).
    pub fn words(&self, path: &str) -> Vec<u32> {
        (0..self.len(path)).map(|i| self.u32(&format!("{path}[{i}]"))).collect()
    }

    /// Mark every leaf under `prefix` as read. For a subtree the crate keeps
    /// as raw bytes by design; say why at the call site.
    pub fn skip(&self, prefix: &str) {
        let mut used = self.used.borrow_mut();
        let before = used.len();
        for k in self.leaves.keys().filter(|k| k.starts_with(prefix)) {
            used.insert(k.clone());
        }
        assert!(used.len() > before || self.leaves.keys().any(|k| k.starts_with(prefix)), "{}: skip({prefix:?}) matched nothing", self.type_name);
    }

    /// Fail unless every leaf was read.
    pub fn finish(&self) {
        let used = self.used.borrow();
        let unread: Vec<&String> = self.leaves.keys().filter(|k| !used.contains(*k)).collect();
        assert!(unread.is_empty(), "{}: fields the test never checked: {unread:#?}", self.type_name);
    }

    /// Check that `encoded` is exactly this value's encoding, reporting the
    /// first differing RFC field rather than a byte offset.
    pub fn assert_encoding(&self, encoded: &[u8]) {
        if encoded == self.bytes {
            return;
        }
        let decoded = self.spec.decode(&self.type_name, encoded).unwrap_or_else(|e| panic!("{}: the crate's encoding is not valid XDR for this type: {e}\n  crate: {}\n  rfc:   {}", self.type_name, hex(encoded), hex(&self.bytes)));
        let mut got = BTreeMap::new();
        decoded.flatten("", &mut got);
        let mut diffs = Vec::new();
        for (k, want) in &self.leaves {
            match got.get(k) {
                Some(have) if have == want => {},
                Some(have) => diffs.push(format!("{k}: crate sent {have:?}, expected {want:?}")),
                None => diffs.push(format!("{k}: missing from the crate's encoding")),
            }
        }
        for k in got.keys().filter(|k| !self.leaves.contains_key(*k)) {
            diffs.push(format!("{k}: present only in the crate's encoding"));
        }
        panic!("{}: encoding differs from the RFC reference:\n  {}\n  crate: {}\n  rfc:   {}", self.type_name, diffs.join("\n  "), hex(encoded), hex(&self.bytes));
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
