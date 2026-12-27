//! An XDR-language interpreter: the reference the conformance tests check against.
//!
//! The NFSv4 RFCs publish their wire formats as machine-readable XDR
//! (RFC 4506 sec. 6). The files under `tests/xdr/` are those definitions,
//! extracted verbatim. This module parses them and can then, for any type the
//! RFCs name, produce a valid encoded value and decode one strictly.
//!
//! That makes it a reference that shares nothing with the crate's own
//! hand-written codecs. A test asks it for an encoded `nfs_resop4` and checks
//! what the crate decodes field by field, or builds an `ArgOp` from the
//! generated field values and checks that the crate's bytes decode back to the
//! same value here. A field the crate encodes in the wrong order, at the wrong
//! width, or not at all shows up as a mismatch at a named RFC field path.
//!
//! Every generated leaf is derived from a hash of its own field path, so two
//! fields never share a value by accident and a swap cannot go unnoticed.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    Plain,
    Fixed(usize),
    Var(Option<usize>),
    Optional,
}

#[derive(Clone, Debug)]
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

#[derive(Default)]
pub struct Spec {
    consts: HashMap<String, i128>,
    types: HashMap<String, TypeDef>,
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
                    let mut fields = Vec::new();
                    while !self.eat('}') {
                        fields.push(self.declaration());
                        self.punct(';');
                    }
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
                    // The procedure table: not a data type. Skip to its end.
                    let mut depth = 0usize;
                    loop {
                        match self.next() {
                            Tok::Punct('{') => depth += 1,
                            Tok::Punct('}') => depth -= 1,
                            Tok::Punct(';') if depth == 0 => break,
                            _ => {},
                        }
                    }
                },
                other => panic!("unexpected XDR keyword {other:?} at token {}", self.pos),
            }
        }
    }

    fn declaration(&mut self) -> Decl {
        let first = self.ident();
        let base = match first.as_str() {
            "void" => return Decl { base: Base::Void, name: String::new(), shape: Shape::Plain },
            "opaque" => Base::Opaque,
            "string" => Base::Str,
            "unsigned" => match self.ident().as_str() {
                "int" => Base::U32,
                "hyper" => Base::U64,
                other => panic!("unsigned {other}"),
            },
            "int" | "int32_t" => Base::I32,
            "uint32_t" => Base::U32,
            "hyper" | "int64_t" => Base::I64,
            "uint64_t" => Base::U64,
            "bool" => Base::Bool,
            _ => Base::Named(first),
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

    fn typedef(&self, name: &str) -> &TypeDef {
        self.types.get(name).unwrap_or_else(|| panic!("XDR type {name} is not defined"))
    }

    fn add_enum_member(&mut self, ty: &str, member: &str, value: i64) {
        self.consts.insert(member.to_owned(), i128::from(value));
        match self.types.get_mut(ty) {
            Some(TypeDef::Enum(members)) => members.push((member.to_owned(), value)),
            _ => panic!("{ty} is not an enum"),
        }
    }

    fn add_union_case(&mut self, ty: &str, label: &str, arm_type: &str, arm_name: &str) {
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
    pub fn generate(&self, type_name: &str, choices: &[(&str, &str)]) -> Vector {
        let map: HashMap<String, String> = choices.iter().map(|&(k, v)| (k.to_owned(), v.to_owned())).collect();
        let used = RefCell::new(BTreeSet::new());
        let g = Gen { spec: self, choices: &map, used: &used, stack: RefCell::new(Vec::new()) };
        let value = g.base(&Base::Named(type_name.to_owned()), "");
        let unused: Vec<&String> = map.keys().filter(|k| !used.borrow().contains(*k)).collect();
        assert!(unused.is_empty(), "{type_name}: choices that matched no field: {unused:?}");
        Vector::new(type_name, value)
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
            Base::Named(name) => match self.typedef(name) {
                TypeDef::Enum(members) => {
                    let v = cur.u32(path)?;
                    if members.iter().any(|&(_, m)| m as u32 == v) { Ok(Value::U32(v)) } else { Err(format!("{path}: {v} is not a member of enum {name}")) }
                },
                TypeDef::Struct(fields) => {
                    let mut out = Vec::with_capacity(fields.len());
                    for f in fields {
                        out.push((f.name.clone(), self.dec_decl(f, cur, &join(path, &f.name))?));
                    }
                    Ok(Value::Struct(out))
                },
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
            Base::Named(name) => {
                self.stack.borrow_mut().push(name.clone());
                let v = self.named(name, path, h);
                self.stack.borrow_mut().pop();
                v
            },
        }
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
                Value::Struct(fields.iter().map(|f| (f.name.clone(), self.decl(f, &join(path, &f.name)))).collect())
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
pub struct Vector {
    pub type_name: String,
    pub value: Value,
    pub bytes: Vec<u8>,
    leaves: BTreeMap<String, Leaf>,
    used: RefCell<BTreeSet<String>>,
}

impl Vector {
    fn new(type_name: &str, value: Value) -> Self {
        let mut leaves = BTreeMap::new();
        value.flatten("", &mut leaves);
        let bytes = value.to_bytes();
        Self { type_name: type_name.to_owned(), value, bytes, leaves, used: RefCell::new(BTreeSet::new()) }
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
        let decoded = spec().decode(&self.type_name, encoded).unwrap_or_else(|e| panic!("{}: the crate's encoding is not valid XDR for this type: {e}\n  crate: {}\n  rfc:   {}", self.type_name, hex(encoded), hex(&self.bytes)));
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

// ---------------------------------------------------------------------------
// The loaded specification
// ---------------------------------------------------------------------------

/// RFC 5531 sec. 8.2 and Appendix A, and RFC 2203 sec. 5.1 for RPCSEC_GSS.
/// RFC 7863 takes the flavor numbers and `authsys_parms` from the system's
/// RPC headers instead of defining them.
const RPC_PRELUDE: &str = "
const AUTH_NONE = 0;
const AUTH_SYS = 1;
const RPCSEC_GSS = 6;
struct authsys_parms {
    unsigned int stamp;
    string machinename<255>;
    unsigned int uid;
    unsigned int gid;
    unsigned int gids<16>;
};
";

/// RFC 8275 sec. 5 names the attribute type in prose only.
const UMASK_GLUE: &str = "typedef mode_umask4 fattr4_mode_umask;";

/// The NFSv4.2 protocol with every published extension folded in.
pub fn spec() -> &'static Spec {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut s = Spec::default();
        s.load(RPC_PRELUDE);
        s.load(include_str!("../xdr/rfc7863-nfsv42.x"));

        // RFC 8276 (extended attributes). Its additions to the existing enums
        // and unions are given as comments, one of which contains a nested
        // comment that ends it early; that block is cut before parsing and the
        // additions are applied below.
        let xattr = include_str!("../xdr/rfc8276-xattr.x");
        let start = xattr.find("/* Following lines are to be added to enum nfsstat4 */").expect("RFC 8276 nfsstat4 marker");
        let end = xattr.find("struct GETXATTR4args").expect("RFC 8276 GETXATTR4args");
        s.load(&format!("{}{}", &xattr[..start], &xattr[end..]));
        s.add_enum_member("nfsstat4", "NFS4ERR_NOXATTR", 10095);
        s.add_enum_member("nfsstat4", "NFS4ERR_XATTR2BIG", 10096);
        for (op, num, args, res, arm) in [
            ("OP_GETXATTR", 72, "GETXATTR4args", "GETXATTR4res", "opgetxattr"),
            ("OP_SETXATTR", 73, "SETXATTR4args", "SETXATTR4res", "opsetxattr"),
            ("OP_LISTXATTRS", 74, "LISTXATTRS4args", "LISTXATTRS4res", "oplistxattrs"),
            ("OP_REMOVEXATTR", 75, "REMOVEXATTR4args", "REMOVEXATTR4res", "opremovexattr"),
        ] {
            s.add_enum_member("nfs_opnum4", op, num);
            s.add_union_case("nfs_argop4", op, args, arm);
            s.add_union_case("nfs_resop4", op, res, arm);
        }

        // RFC 8275 (umask).
        s.load(include_str!("../xdr/rfc8275-umask.x"));
        s.load(UMASK_GLUE);

        // RFC 9754 (OPEN XOR delegation, delegated timestamps). It redefines
        // open_delegation_type4 with two more members; sec. 5 gives them the
        // bodies of the read and write delegations.
        s.load(include_str!("../xdr/rfc9754-open-delegation.x"));
        s.add_union_case("open_delegation4", "OPEN_DELEGATE_READ_ATTRS_DELEG", "open_read_delegation4", "read");
        s.add_union_case("open_delegation4", "OPEN_DELEGATE_WRITE_ATTRS_DELEG", "open_write_delegation4", "write");

        // Layout types: flexible files, block, SCSI, objects. RFC 7863's
        // layouttype4 lists only the three that existed when it was written;
        // RFC 8435 sec. 13 and RFC 8154 sec. 5 register the other two.
        s.add_enum_member("layouttype4", "LAYOUT4_FLEX_FILES", 4);
        s.add_enum_member("layouttype4", "LAYOUT4_SCSI", 5);
        s.load(include_str!("../xdr/rfc8435-flexfiles.x"));
        s.load(include_str!("../xdr/rfc5663-block.x"));
        s.load(include_str!("../xdr/rfc8154-scsi.x"));
        s.load(include_str!("../xdr/rfc5664-objects.x"));

        // RFC 9766 (LAYOUT_WCC, operation 77). Operation 76 is unassigned.
        s.load(include_str!("../xdr/rfc9766-layout-wcc.x"));
        s.add_enum_member("nfs_opnum4", "OP_LAYOUT_WCC", 77);
        s.add_union_case("nfs_argop4", "OP_LAYOUT_WCC", "LAYOUT_WCC4args", "oplayout_wcc");
        s.add_union_case("nfs_resop4", "OP_LAYOUT_WCC", "LAYOUT_WCC4res", "oplayout_wcc");
        s
    })
}

// ---------------------------------------------------------------------------
// The interpreter's own tests
// ---------------------------------------------------------------------------

#[test]
fn every_named_type_resolves() {
    let s = spec();
    let mut missing = BTreeSet::new();
    let check = |d: &Decl, missing: &mut BTreeSet<String>| {
        if let Base::Named(n) = &d.base {
            if !s.has_type(n) {
                missing.insert(n.clone());
            }
        }
    };
    for def in s.types.values() {
        match def {
            TypeDef::Enum(_) => {},
            TypeDef::Struct(fields) => fields.iter().for_each(|f| check(f, &mut missing)),
            TypeDef::Union { disc, cases, default } => {
                check(disc, &mut missing);
                cases.iter().for_each(|(_, arm)| check(arm, &mut missing));
                default.iter().for_each(|arm| check(arm, &mut missing));
            },
            TypeDef::Alias(d) => check(d, &mut missing),
        }
    }
    assert!(missing.is_empty(), "types referenced but never defined: {missing:?}");
}

#[test]
fn generated_values_decode_to_themselves() {
    let s = spec();
    // Every operation of the forward and callback programs, arguments and
    // results, in every arm the unions define.
    for (union, disc) in [("nfs_argop4", "argop"), ("nfs_resop4", "resop"), ("nfs_cb_argop4", "argop"), ("nfs_cb_resop4", "resop")] {
        let TypeDef::Union { cases, .. } = s.typedef(union) else { panic!("{union} is a union") };
        for (labels, _) in cases {
            let label = labels[0].to_string();
            let v = s.generate(union, &[(disc, &label)]);
            let back = s.decode(union, &v.bytes).unwrap_or_else(|e| panic!("{union} op {label}: {e}"));
            assert_eq!(back, v.value, "{union} op {label}");
        }
    }
}

#[test]
fn strict_decode_rejects_malformed_input() {
    let s = spec();
    // stateid4 is 16 bytes; one short, one long.
    assert!(s.decode("stateid4", &[0; 15]).is_err());
    assert!(s.decode("stateid4", &[0; 20]).is_err());
    // A bool that is neither 0 nor 1.
    assert!(s.decode("RECLAIM_COMPLETE4args", &2u32.to_be_bytes()).is_err());
    // An enum value the type does not list.
    assert!(s.decode("nfs_ftype4", &99u32.to_be_bytes()).is_err());
    // Non-zero padding after a 1-byte opaque.
    assert!(s.decode("nfs_fh4", &[0, 0, 0, 1, 0xAA, 0, 0, 1]).is_err());
    assert!(s.decode("nfs_fh4", &[0, 0, 0, 1, 0xAA, 0, 0, 0]).is_ok());
    // A length over the declared bound (NFS4_FHSIZE is 128).
    let mut long = 129u32.to_be_bytes().to_vec();
    long.resize(4 + 132, 0);
    assert!(s.decode("nfs_fh4", &long).is_err());
}

#[test]
fn known_encodings_match_by_hand() {
    let s = spec();
    // PUTFH of a 3-byte handle: opcode 22, length 3, bytes, one pad byte.
    let v = s.generate("nfs_argop4", &[("argop", "OP_PUTFH"), ("opputfh.object", "hex:aabbcc")]);
    assert_eq!(v.bytes, [0, 0, 0, 22, 0, 0, 0, 3, 0xaa, 0xbb, 0xcc, 0]);
    // SEQUENCE arguments are 16 + 4 * 4 bytes after the opcode.
    let v = s.generate("nfs_argop4", &[("argop", "OP_SEQUENCE")]);
    assert_eq!(v.bytes.len(), 4 + 16 + 16);
    assert_eq!(&v.bytes[..4], &53u32.to_be_bytes());
    // The extensions are merged in.
    assert_eq!(s.constant("OP_REMOVEXATTR"), 75);
    assert_eq!(s.constant("NFS4ERR_XATTR2BIG"), 10096);
    assert_eq!(s.constant("FATTR4_OPEN_ARGUMENTS"), 86);
    assert_eq!(s.constant("OPEN_DELEGATE_WRITE_ATTRS_DELEG"), 5);
}

#[test]
fn vector_accessors_read_every_leaf_shape() {
    let s = spec();
    // READDIR's reply has the shapes the accessors exist for: a fixed opaque,
    // a self-referential optional chain, counted arrays, strings and a bool.
    let v = s.generate("nfs_resop4", &[("resop", "OP_READDIR"), ("opreaddir.status", "NFS4_OK")]);
    assert_eq!(v.u32("resop"), 26);
    assert_eq!(v.u32("opreaddir.status"), 0);
    let _: [u8; 8] = v.fixed("opreaddir.resok4.cookieverf");
    let mut entry = "opreaddir.resok4.reply.entries".to_owned();
    let mut seen = 0;
    while v.present(&entry) {
        assert_ne!(v.u64(&format!("{entry}.cookie")), 0);
        assert!(!v.string(&format!("{entry}.name")).is_empty());
        assert!(v.words(&format!("{entry}.attrs.attrmask")).is_empty());
        assert!(v.bytes(&format!("{entry}.attrs.attr_vals")).is_empty());
        entry.push_str(".nextentry");
        seen += 1;
    }
    assert_eq!(seen, 2, "the optional chain is bounded at two entries");
    let _ = v.bool("opreaddir.resok4.reply.eof");
    v.finish();
    v.assert_encoding(&v.bytes);
    assert!(!hex(&v.bytes).is_empty());

    // skip() covers a subtree, and a signed field reads back as written.
    let t = s.generate("nfstime4", &[("seconds", "=5")]);
    assert_eq!(t.i64("seconds"), 5);
    t.skip("nseconds");
    t.finish();
    assert_eq!(s.generate("bitmap4", &[(".#", "3")]).len(""), 3);
}
