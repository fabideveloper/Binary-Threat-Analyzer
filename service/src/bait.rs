//! Bait files that look like the documents people keep. Each one is a valid file of its
//! type, and its name and contents come from a secret seed made for this PC, so no two PCs
//! have the same bait and no list of names gives it away.

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, ZlibEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Bigger files than this are not bait any more, whatever they were.
pub const MAX_SIZE: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Docx,
    Xlsx,
    Pdf,
    Png,
    Txt,
    Csv,
}

impl Kind {
    pub fn extension(self) -> &'static str {
        match self {
            Kind::Docx => "docx",
            Kind::Xlsx => "xlsx",
            Kind::Pdf => "pdf",
            Kind::Png => "png",
            Kind::Txt => "txt",
            Kind::Csv => "csv",
        }
    }

    /// What the file is, in words people know.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Docx => "Word document",
            Kind::Xlsx => "Excel workbook",
            Kind::Pdf => "PDF",
            Kind::Png => "picture",
            Kind::Txt => "text file",
            Kind::Csv => "CSV file",
        }
    }
}

/// What a bait file is like now, compared with how BTA made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Same,
    /// Changed, but still a valid file of its type: someone edited it.
    Edited,
    /// No longer a valid file of its type: encrypted, overwritten or cut short.
    Scrambled,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn judge(kind: Kind, sha256: &str, bytes: &[u8]) -> State {
    if sha256_hex(bytes) == sha256 {
        State::Same
    } else if valid(kind, bytes) {
        State::Edited
    } else {
        State::Scrambled
    }
}

/// Whether the bytes still form a file of this type, down to its checksums. Ransomware that
/// encrypts only part of a file still breaks them.
pub fn valid(kind: Kind, bytes: &[u8]) -> bool {
    match kind {
        Kind::Docx | Kind::Xlsx => is_ole(bytes) || zip_ok(bytes),
        Kind::Pdf => pdf_ok(bytes),
        Kind::Png => png_ok(bytes),
        Kind::Txt | Kind::Csv => text_ok(bytes),
    }
}

/// An Office file saved with a password is an OLE container, not a zip.
fn is_ole(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?)))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn zip_ok(bytes: &[u8]) -> bool {
    (|| {
        let floor = bytes.len().saturating_sub(22 + 65_535);
        let end = (floor..=bytes.len().checked_sub(22)?).rev().find(|&i| u32_at(bytes, i) == Some(0x0605_4B50))?;
        let (count, mut at) = (u16_at(bytes, end + 10)?, u32_at(bytes, end + 16)? as usize);
        let (mut names, mut unpacked) = (false, 0u64);
        for _ in 0..count {
            if u32_at(bytes, at)? != 0x0201_4B50 {
                return None;
            }
            let (method, crc, packed, size) = (u16_at(bytes, at + 10)?, u32_at(bytes, at + 16)?, u32_at(bytes, at + 20)? as usize, u32_at(bytes, at + 24)?);
            let (name_len, extra_len, comment_len, local) = (u16_at(bytes, at + 28)?, u16_at(bytes, at + 30)?, u16_at(bytes, at + 32)?, u32_at(bytes, at + 42)? as usize);
            names |= bytes.get(at + 46..at + 46 + name_len)? == b"[Content_Types].xml";
            at += 46 + name_len + extra_len + comment_len;
            if u32_at(bytes, local)? != 0x0403_4B50 {
                return None;
            }
            let start = local + 30 + u16_at(bytes, local + 26)? + u16_at(bytes, local + 28)?;
            let data = bytes.get(start..start + packed)?;
            unpacked += u64::from(size);
            if unpacked > 64 * 1024 * 1024 {
                return None;
            }
            let plain = match method {
                0 => data.to_vec(),
                8 => {
                    let mut out = Vec::with_capacity(size as usize);
                    DeflateDecoder::new(data).take(u64::from(size) + 1).read_to_end(&mut out).ok()?;
                    out
                }
                _ => return Some(true),
            };
            if plain.len() != size as usize || crc32fast::hash(&plain) != crc {
                return None;
            }
        }
        Some(names)
    })()
    .unwrap_or(false)
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|i| i + from)
}

fn pdf_ok(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"%PDF-") || find(bytes, b"%%EOF", bytes.len().saturating_sub(1024)).is_none() {
        return false;
    }
    let Some(sx) = (0..bytes.len().saturating_sub(9)).rev().find(|&i| bytes[i..].starts_with(b"startxref")) else { return false };
    let digits: String = bytes[sx + 9..].iter().skip_while(|b| b.is_ascii_whitespace()).take_while(|b| b.is_ascii_digit()).map(|&b| char::from(b)).collect();
    let Some(target) = digits.parse::<usize>().ok().and_then(|o| bytes.get(o..)) else { return false };
    if !(target.starts_with(b"xref") || target.first().is_some_and(u8::is_ascii_digit)) {
        return false;
    }
    let mut at = 0;
    while let Some(s) = find(bytes, b"stream", at) {
        let body = match bytes.get(s + 6..) {
            Some([b'\r', b'\n', ..]) => s + 8,
            Some([b'\n', ..]) => s + 7,
            _ => {
                at = s + 6;
                continue;
            }
        };
        let Some(end) = find(bytes, b"endstream", body) else { return false };
        let dict_from = bytes[..s].windows(2).rposition(|w| w == b"<<").unwrap_or(0);
        if find(&bytes[dict_from..s], b"/FlateDecode", 0).is_some() {
            let mut out = Vec::new();
            if ZlibDecoder::new(&bytes[body..end]).take(64 * 1024 * 1024).read_to_end(&mut out).is_err() {
                return false;
            }
        }
        at = end + 9;
    }
    true
}

fn png_ok(bytes: &[u8]) -> bool {
    const SIGNATURE: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if !bytes.starts_with(SIGNATURE) {
        return false;
    }
    let mut at = SIGNATURE.len();
    let mut first = true;
    while let Some(len) = bytes.get(at..at + 4).map(|l| u32::from_be_bytes([l[0], l[1], l[2], l[3]]) as usize) {
        let Some(chunk) = bytes.get(at + 4..at + 8 + len) else { return false };
        let Some(crc) = bytes.get(at + 8 + len..at + 12 + len).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])) else { return false };
        if crc32fast::hash(chunk) != crc || (first && &chunk[..4] != b"IHDR") {
            return false;
        }
        first = false;
        at += 12 + len;
        if &chunk[..4] == b"IEND" {
            return bytes.len() - at <= 64;
        }
    }
    false
}

fn text_ok(bytes: &[u8]) -> bool {
    let text = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        match String::from_utf16(&units) {
            Ok(t) => t,
            Err(_) => return false,
        }
    } else {
        match std::str::from_utf8(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)) {
            Ok(t) => t.to_owned(),
            Err(_) => return false,
        }
    };
    let total = text.chars().count();
    let odd = text.chars().filter(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n' | '\u{c}')).count();
    odd * 100 <= total
}

/// SplitMix64, started from a hash of everything that decides a file.
struct Rng(u64);

impl Rng {
    fn new(parts: &[&[u8]]) -> Self {
        let mut h = Sha256::new();
        for p in parts {
            h.update((p.len() as u64).to_le_bytes());
            h.update(p);
        }
        let digest = h.finalize();
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        Self(u64::from_le_bytes(first))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

/// A number from the seed for things that should vary per PC but stay the same between runs,
/// such as how long to wait before planting the next file in a folder.
pub fn spread(seed: &[u8], what: &str, n: u64) -> u64 {
    Rng::new(&[seed, what.as_bytes()]).next() % n.max(1)
}

const MONTHS: &[&str] = &["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

const DOCS: &[&str] = &[
    "Cover letter", "Meeting notes", "Lease agreement", "Project proposal", "Speech", "Reference letter", "Personal statement", "Thesis draft",
    "Kitchen renovation", "Insurance claim", "Travel itinerary", "Book club notes", "Garden plan", "Recipes", "Family tree", "Volunteer schedule",
    "Resume", "Complaint letter", "Minutes", "Newsletter", "Job description", "Statement of work", "Contract", "Essay", "Lesson plan",
    "Grant application", "Wedding checklist", "Moving checklist", "Business plan", "Letter to the landlord", "Training plan", "Story ideas",
];
const SHEETS: &[&str] = &[
    "Budget", "Household budget", "Expenses", "Mortgage", "Inventory", "Mileage log", "Savings plan", "Christmas list", "Workout log", "Bills",
    "Timesheet", "Invoices", "Tax deductions", "Utility costs", "Guest list", "Car costs", "Holiday budget", "Loan schedule", "Portfolio",
    "Price list", "Sales", "Hours", "Rent payments", "Weekly planner", "Subscriptions",
];
const PDFS: &[&str] = &[
    "Bank statement", "Invoice", "Tax return", "Payslip", "Rental contract", "Boarding pass", "Warranty", "Receipt", "Insurance policy",
    "Utility bill", "Medical report", "Lab results", "Vaccination record", "Purchase agreement", "Scan", "Certificate", "Pension statement",
    "Phone bill", "Ticket", "Diploma", "Credit card statement", "Payment confirmation", "Order confirmation", "Tenancy deposit",
];
const NOTES: &[&str] = &[
    "Notes", "To do", "Shopping list", "Ideas", "Addresses", "Gift ideas", "Reading list", "Phone numbers", "Packing list", "Meal plan", "Plans",
    "Reminders", "Draft", "Movies to watch", "Bookmarks", "Wish list",
];
const EXPORTS: &[&str] = &["transactions", "export", "Bank export", "statement", "orders", "expenses", "report", "Account history", "budget", "payments"];

const OPENERS: &[&str] = &[
    "As discussed", "Following our call", "For the record", "In short", "To summarise", "Going forward", "As agreed", "For next time", "Overall",
    "In addition", "Just to confirm", "After the last visit",
];
const CLAUSES: &[&str] = &[
    "the costs came in slightly under the estimate",
    "we still need the signed copy before the end of the month",
    "the dates can move by a week if needed",
    "the second option looks more realistic",
    "everyone agreed to share the updated plan",
    "the deposit has been paid in full",
    "the contractor will send a revised quote",
    "the remaining items are listed below",
    "we should look at this again in spring",
    "the originals are kept in the usual folder",
    "the payment schedule stays the same",
    "the old figures were corrected",
    "nothing changes for the existing agreement",
    "a reminder goes out two weeks before",
    "the final version needs one more read-through",
    "the appointment was moved to the following Tuesday",
    "the insurance covers most of the repair",
    "we need two more quotes before deciding",
    "the new rate starts at the beginning of next month",
    "the receipts for the last quarter are attached",
];
const TASKS: &[&str] = &[
    "Call the dentist about the appointment", "Renew the car insurance", "Pay the electricity bill", "Book flights for the summer",
    "Return the library books", "Order a new filter for the coffee machine", "Ask about the warranty", "Send the photos to grandma",
    "Fix the bike tyre", "Cancel the gym membership", "Pick up the dry cleaning", "Water the plants", "Clear out the garage",
    "Update the budget", "Back up the laptop", "Buy a birthday present", "Book the boiler service", "Check the tax refund", "Sort out the attic",
    "Email the landlord about the heating",
];
const ITEMS: &[&str] = &[
    "milk", "eggs", "bread", "coffee", "butter", "apples", "bananas", "rice", "pasta", "tomatoes", "onions", "garlic", "cheese", "yoghurt",
    "olive oil", "chicken", "salmon", "spinach", "potatoes", "carrots", "lemons", "tea", "cereal", "dish soap", "batteries", "light bulbs",
    "toothpaste", "paper towels",
];
const PAYEES: &[(&str, &str, i64, i64)] = &[
    ("Supermarket", "Groceries", -12_000, -800),
    ("Bakery", "Groceries", -1_800, -250),
    ("Petrol station", "Car", -9_000, -2_500),
    ("Pharmacy", "Health", -4_500, -300),
    ("Online order", "Shopping", -15_000, -900),
    ("Restaurant", "Eating out", -9_500, -1_800),
    ("Cafe", "Eating out", -1_200, -280),
    ("Electricity", "Bills", -14_000, -4_000),
    ("Internet", "Bills", -6_000, -2_500),
    ("Mobile phone", "Bills", -4_500, -1_000),
    ("Rent", "Housing", -150_000, -60_000),
    ("Salary", "Income", 180_000, 420_000),
    ("Transfer", "Transfers", -50_000, 50_000),
    ("Cinema", "Leisure", -3_200, -900),
    ("Bookshop", "Leisure", -4_000, -700),
    ("Hardware store", "Home", -12_000, -500),
    ("Train ticket", "Travel", -9_000, -300),
    ("Parking", "Car", -1_500, -200),
    ("Insurance", "Bills", -11_000, -2_000),
    ("Gym", "Health", -5_000, -2_000),
];

/// Days since 1970-01-01 to a calendar date.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

struct Day {
    y: i64,
    m: u32,
    d: u32,
}

impl Day {
    fn back(today: i64, days: i64) -> Self {
        let (y, m, d) = civil(today - days);
        Self { y, m, d }
    }

    fn iso(&self) -> String {
        format!("{}-{:02}-{:02}", self.y, self.m, self.d)
    }
}

fn money(cents: i64) -> String {
    format!("{}{}.{:02}", if cents < 0 { "-" } else { "" }, cents.abs() / 100, cents.abs() % 100)
}

fn sentence(rng: &mut Rng) -> String {
    let clause = rng.pick(CLAUSES);
    if rng.chance(45) {
        format!("{}, {clause}.", rng.pick(OPENERS))
    } else {
        let mut c = clause.chars();
        c.next().map(|f| format!("{}{}.", f.to_uppercase(), c.as_str())).unwrap_or_default()
    }
}

fn paragraphs(rng: &mut Rng, lo: usize, hi: usize) -> Vec<String> {
    (0..rng.range(lo, hi)).map(|_| (0..rng.range(2, 5)).map(|_| sentence(rng)).collect::<Vec<_>>().join(" ")).collect()
}

fn ledger(rng: &mut Rng, today: i64, rows: usize) -> Vec<[String; 4]> {
    let mut back = rng.range(rows, rows * 3) as i64;
    (0..rows)
        .map(|_| {
            back = (back - rng.range(0, 3) as i64).max(0);
            let (payee, category, lo, hi) = rng.pick(PAYEES);
            let cents = lo + rng.below((hi - lo).max(1) as usize) as i64;
            [Day::back(today, back).iso(), payee.to_owned(), category.to_owned(), money(cents)]
        })
        .collect()
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A zip the way Office writes it: deflated parts, every date 1980-01-01.
fn zip(parts: &[(&str, String)]) -> Vec<u8> {
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for (name, text) in parts {
        let data = text.as_bytes();
        let crc = crc32fast::hash(data);
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        let _ = enc.write_all(data);
        let packed = enc.finish().unwrap_or_default();
        let offset = out.len() as u32;
        let common = |v: &mut Vec<u8>| {
            v.extend(20u16.to_le_bytes());
            v.extend(0u16.to_le_bytes());
            v.extend(8u16.to_le_bytes());
            v.extend(0u16.to_le_bytes());
            v.extend(0x21u16.to_le_bytes());
            v.extend(crc.to_le_bytes());
            v.extend((packed.len() as u32).to_le_bytes());
            v.extend((data.len() as u32).to_le_bytes());
            v.extend((name.len() as u16).to_le_bytes());
            v.extend(0u16.to_le_bytes());
        };
        out.extend(0x0403_4B50u32.to_le_bytes());
        common(&mut out);
        out.extend(name.as_bytes());
        out.extend(&packed);
        central.extend(0x0201_4B50u32.to_le_bytes());
        central.extend(45u16.to_le_bytes());
        common(&mut central);
        central.extend([0u8; 6]);
        central.extend(0u32.to_le_bytes());
        central.extend(offset.to_le_bytes());
        central.extend(name.as_bytes());
    }
    let start = out.len() as u32;
    out.extend(&central);
    out.extend(0x0605_4B50u32.to_le_bytes());
    out.extend([0u8; 4]);
    out.extend((parts.len() as u16).to_le_bytes());
    out.extend((parts.len() as u16).to_le_bytes());
    out.extend((central.len() as u32).to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out
}

const XML_HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#;
const RELS_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const OFFICE_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn properties(title: &str, author: &str, app: &str, stamp: &str) -> [String; 2] {
    [
        format!(
            r#"{XML_HEAD}<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>{}</dc:title><dc:creator>{}</dc:creator><cp:lastModifiedBy>{}</cp:lastModifiedBy><dcterms:created xsi:type="dcterms:W3CDTF">{stamp}</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">{stamp}</dcterms:modified></cp:coreProperties>"#,
            xml(title),
            xml(author),
            xml(author)
        ),
        format!(r#"{XML_HEAD}<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>{app}</Application><DocSecurity>0</DocSecurity></Properties>"#),
    ]
}

fn root_rels(main: &str) -> String {
    format!(
        r#"{XML_HEAD}<Relationships xmlns="{RELS_NS}"><Relationship Id="rId3" Type="{OFFICE_REL}/extended-properties" Target="docProps/app.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId1" Type="{OFFICE_REL}/officeDocument" Target="{main}"/></Relationships>"#
    )
}

fn content_types(overrides: &[(&str, &str)]) -> String {
    let mut s = format!(
        r#"{XML_HEAD}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>"#
    );
    for (part, kind) in overrides.iter().chain(&[
        ("/docProps/core.xml", "application/vnd.openxmlformats-package.core-properties+xml"),
        ("/docProps/app.xml", "application/vnd.openxmlformats-officedocument.extended-properties+xml"),
    ]) {
        s.push_str(&format!(r#"<Override PartName="{part}" ContentType="{kind}"/>"#));
    }
    s.push_str("</Types>");
    s
}

fn docx(title: &str, body: &[String], author: &str, stamp: &str) -> Vec<u8> {
    const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    let mut doc = format!(
        r#"{XML_HEAD}<w:document xmlns:w="{W}" xmlns:r="{OFFICE_REL}"><w:body><w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr><w:r><w:t>{}</w:t></w:r></w:p>"#,
        xml(title)
    );
    for p in body {
        doc.push_str(&format!(r#"<w:p><w:r><w:t xml:space="preserve">{}</w:t></w:r></w:p>"#, xml(p)));
    }
    doc.push_str(r#"<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="708" w:footer="708" w:gutter="0"/><w:cols w:space="708"/></w:sectPr></w:body></w:document>"#);
    let styles = format!(
        r#"{XML_HEAD}<w:styles xmlns:w="{W}"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="22"/><w:lang w:val="en-GB"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="160" w:line="259" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:rPr><w:sz w:val="56"/></w:rPr></w:style></w:styles>"#
    );
    let settings = format!(r#"{XML_HEAD}<w:settings xmlns:w="{W}"><w:zoom w:percent="100"/><w:defaultTabStop w:val="720"/><w:characterSpacingControl w:val="doNotCompress"/><w:compat><w:compatSetting w:name="compatibilityMode" w:uri="http://schemas.microsoft.com/office/word" w:val="15"/></w:compat></w:settings>"#);
    let rels = format!(
        r#"{XML_HEAD}<Relationships xmlns="{RELS_NS}"><Relationship Id="rId2" Type="{OFFICE_REL}/settings" Target="settings.xml"/><Relationship Id="rId1" Type="{OFFICE_REL}/styles" Target="styles.xml"/></Relationships>"#
    );
    let [core, app] = properties(title, author, "Microsoft Office Word", stamp);
    zip(&[
        (
            "[Content_Types].xml",
            content_types(&[
                ("/word/document.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"),
                ("/word/styles.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"),
                ("/word/settings.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"),
            ]),
        ),
        ("_rels/.rels", root_rels("word/document.xml")),
        ("word/document.xml", doc),
        ("word/_rels/document.xml.rels", rels),
        ("word/styles.xml", styles),
        ("word/settings.xml", settings),
        ("docProps/core.xml", core),
        ("docProps/app.xml", app),
    ])
}

fn column(i: usize) -> char {
    char::from(b'A' + i as u8)
}

fn xlsx(title: &str, rows: &[[String; 4]], author: &str, stamp: &str) -> Vec<u8> {
    const S: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let mut sheet = format!(r#"{XML_HEAD}<worksheet xmlns="{S}" xmlns:r="{OFFICE_REL}"><cols><col min="1" max="1" width="12" customWidth="1"/><col min="2" max="3" width="20" customWidth="1"/><col min="4" max="4" width="12" customWidth="1"/></cols><sheetData><row r="1">"#);
    for (i, h) in ["Date", "Description", "Category", "Amount"].iter().enumerate() {
        sheet.push_str(&format!(r#"<c r="{}1" t="inlineStr"><is><t>{h}</t></is></c>"#, column(i)));
    }
    sheet.push_str("</row>");
    for (n, row) in rows.iter().enumerate() {
        let r = n + 2;
        sheet.push_str(&format!(r#"<row r="{r}">"#));
        for (i, cell) in row.iter().enumerate() {
            if i == 3 {
                sheet.push_str(&format!(r#"<c r="D{r}"><v>{cell}</v></c>"#));
            } else {
                sheet.push_str(&format!(r#"<c r="{}{r}" t="inlineStr"><is><t>{}</t></is></c>"#, column(i), xml(cell)));
            }
        }
        sheet.push_str("</row>");
    }
    let total = rows.len() + 2;
    sheet.push_str(&format!(r#"<row r="{total}"><c r="C{total}" t="inlineStr"><is><t>Total</t></is></c><c r="D{total}"><f>SUM(D2:D{})</f></c></row></sheetData></worksheet>"#, total - 1));
    let workbook = format!(r#"{XML_HEAD}<workbook xmlns="{S}" xmlns:r="{OFFICE_REL}"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets><calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>"#);
    let rels = format!(
        r#"{XML_HEAD}<Relationships xmlns="{RELS_NS}"><Relationship Id="rId2" Type="{OFFICE_REL}/styles" Target="styles.xml"/><Relationship Id="rId1" Type="{OFFICE_REL}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#
    );
    let styles = format!(
        r#"{XML_HEAD}<styleSheet xmlns="{S}"><fonts count="1"><font><sz val="11"/><name val="Calibri"/><family val="2"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>"#
    );
    let [core, app] = properties(title, author, "Microsoft Excel", stamp);
    zip(&[
        (
            "[Content_Types].xml",
            content_types(&[
                ("/xl/workbook.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"),
                ("/xl/worksheets/sheet1.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"),
                ("/xl/styles.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"),
            ]),
        ),
        ("_rels/.rels", root_rels("xl/workbook.xml")),
        ("xl/workbook.xml", workbook),
        ("xl/_rels/workbook.xml.rels", rels),
        ("xl/worksheets/sheet1.xml", sheet),
        ("xl/styles.xml", styles),
        ("docProps/core.xml", core),
        ("docProps/app.xml", app),
    ])
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = enc.write_all(data);
    enc.finish().unwrap_or_default()
}

fn pdf_text(text: &str) -> String {
    text.chars().filter(char::is_ascii).collect::<String>().replace('\\', "\\\\").replace('(', "\\(").replace(')', "\\)")
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split_whitespace() {
        let last = lines.last_mut().expect("never empty");
        if !last.is_empty() && last.len() + word.len() + 1 > width {
            lines.push(word.to_owned());
        } else {
            if !last.is_empty() {
                last.push(' ');
            }
            last.push_str(word);
        }
    }
    lines
}

fn pdf(title: &str, lines: &[String], stamp: &str) -> Vec<u8> {
    let mut page = format!("BT\n/F1 16 Tf\n56 780 Td\n({}) Tj\n/F1 10 Tf\n14 TL\n0 -30 Td\n", pdf_text(title));
    for line in lines.iter().take(50) {
        page.push_str(&format!("({}) Tj T*\n", pdf_text(line)));
    }
    page.push_str("ET\n");
    let packed = zlib(page.as_bytes());
    let mut stream = format!("<< /Length {} /Filter /FlateDecode >>\nstream\n", packed.len()).into_bytes();
    stream.extend(&packed);
    stream.extend(b"\nendstream");
    let bodies: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_vec(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
        stream,
        format!("<< /Title ({}) /Producer (Microsoft: Print To PDF) /CreationDate (D:{stamp}) /ModDate (D:{stamp}) >>", pdf_text(title)).into_bytes(),
    ];
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n", i + 1).bytes());
        out.extend(body);
        out.extend(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", bodies.len() + 1).bytes());
    for o in offsets {
        out.extend(format!("{o:010} 00000 n \n").bytes());
    }
    out.extend(format!("trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref}\n%%EOF\n", bodies.len() + 1).bytes());
    out
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend(kind);
    out.extend(data);
    let crc = crc32fast::hash(&out[start..]);
    out.extend(crc.to_be_bytes());
}

/// Something that looks like a screenshot: a window with panels, buttons and lines of text.
fn png(rng: &mut Rng) -> Vec<u8> {
    let (w, h) = (rng.range(80, 128) * 8, rng.range(50, 80) * 8);
    let mut px = vec![0u8; w * h * 3];
    let fill = |px: &mut Vec<u8>, x0: usize, y0: usize, x1: usize, y1: usize, c: [u8; 3]| {
        for y in y0.min(h)..y1.min(h) {
            for x in x0.min(w)..x1.min(w) {
                px[(y * w + x) * 3..(y * w + x) * 3 + 3].copy_from_slice(&c);
            }
        }
    };
    let light = rng.chance(70);
    let (bg, ink, panel) = if light { ([243, 243, 243], [32, 32, 32], [255, 255, 255]) } else { ([32, 32, 32], [228, 228, 228], [44, 44, 44]) };
    let accent = rng.pick(&[[0u8, 103, 192], [16, 124, 16], [196, 43, 28], [136, 23, 152], [202, 80, 16]]);
    fill(&mut px, 0, 0, w, h, bg);
    fill(&mut px, 0, 0, w, 32, panel);
    let side = rng.range(140, 220);
    fill(&mut px, 0, 32, side, h, panel);
    for i in 0..rng.range(4, 9) {
        let y = 48 + i * 30;
        fill(&mut px, 16, y, 16 + rng.range(50, side - 40), y + 9, ink);
    }
    let (cx, cy) = (side + 24, 56);
    fill(&mut px, cx, cy, w - 24, h - 24, panel);
    fill(&mut px, cx + 16, cy + 16, cx + 16 + rng.range(120, 260), cy + 30, ink);
    let mut y = cy + 52;
    while y + 12 < h - 40 {
        let mut x = cx + 16;
        let end = w - 40 - rng.below(120);
        while x < end {
            let word = rng.range(3, 14) * 4;
            fill(&mut px, x, y, (x + word).min(end), y + 8, ink);
            x += word + rng.range(4, 7);
        }
        y += if rng.chance(15) { 34 } else { 18 };
    }
    let bx = w - 24 - 120;
    fill(&mut px, bx, h - 64, bx + 96, h - 36, accent);
    let mut raw = Vec::with_capacity((w * 3 + 1) * h);
    for row in px.chunks_exact(w * 3) {
        raw.push(0);
        raw.extend(row);
    }
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend((w as u32).to_be_bytes());
    ihdr.extend((h as u32).to_be_bytes());
    ihdr.extend([8, 2, 0, 0, 0]);
    png_chunk(&mut out, b"IHDR", &ihdr);
    png_chunk(&mut out, b"sRGB", &[0]);
    png_chunk(&mut out, b"IDAT", &zlib(&raw));
    png_chunk(&mut out, b"IEND", &[]);
    out
}

fn notes_text(rng: &mut Rng, title: &str, today: i64) -> String {
    let mut lines = vec![title.to_owned(), String::new()];
    for _ in 0..rng.range(8, 40) {
        lines.push(match rng.below(5) {
            0 => format!("- {}", rng.pick(ITEMS)),
            1 => format!("[ ] {}", rng.pick(TASKS)),
            2 => format!("[x] {}", rng.pick(TASKS)),
            3 => format!("{}: {}", Day::back(today, rng.range(0, 90) as i64).iso(), sentence(rng)),
            _ => sentence(rng),
        });
        if rng.chance(12) {
            lines.push(String::new());
        }
    }
    lines.join("\r\n") + "\r\n"
}

fn csv_text(rows: &[[String; 4]]) -> String {
    let mut s = String::from("Date,Description,Category,Amount\r\n");
    for r in rows {
        s.push_str(&format!("{},{},{},{}\r\n", r[0], r[1], r[2], r[3]));
    }
    s
}

pub struct Bait {
    pub name: String,
    pub kind: Kind,
    pub bytes: Vec<u8>,
}

/// Where a bait file sorts in its folder. Ransomware walks a folder in name order, either
/// way round, so one file sorts before most real files and one after them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    First,
    Last,
    Anywhere,
}

fn titled(rng: &mut Rng, topics: &[&str], place: Place, year: i64) -> String {
    let late: Vec<&str> = topics.iter().copied().filter(|t| t.chars().next().is_some_and(|c| c.to_ascii_uppercase() >= 'S')).collect();
    let topic = if place == Place::Last && !late.is_empty() { rng.pick(&late) } else { rng.pick(topics) };
    let year = year - rng.below(3) as i64;
    match (place, rng.below(10)) {
        (Place::First, _) => format!("{year} {topic}"),
        (_, 0..=3) => topic.to_owned(),
        (_, 4 | 5) => format!("{topic} {year}"),
        (_, 6) => format!("{topic} {} {year}", rng.pick(MONTHS)),
        (_, 7) => format!("{topic} (final)"),
        (_, 8) => format!("{topic} v{}", rng.range(2, 4)),
        _ => format!("{topic} - copy"),
    }
}

/// Makes the bait file for one slot of a folder. The same seed, folder, slot and generation
/// always give the same file. `pictures` favours images, for picture folders.
pub fn make(seed: &[u8], folder: &str, slot: u32, generation: u32, pictures: bool, author: &str, now_ms: u64) -> Bait {
    let mut rng = Rng::new(&[seed, folder.to_lowercase().as_bytes(), &slot.to_le_bytes(), &generation.to_le_bytes()]);
    let place = match slot {
        0 => Place::First,
        1 => Place::Last,
        _ => Place::Anywhere,
    };
    let today = (now_ms / 86_400_000) as i64;
    let year = civil(today).0;
    let made = Day::back(today, rng.range(0, 400) as i64);
    let stamp_iso = format!("{}T{:02}:{:02}:{:02}Z", made.iso(), rng.range(7, 21), rng.below(60), rng.below(60));
    let stamp_pdf = format!("{}{:02}{:02}{:02}{:02}{:02}", made.y, made.m, made.d, rng.range(7, 21), rng.below(60), rng.below(60));
    let roll = rng.below(100);
    let kind = if pictures && roll < 60 {
        Kind::Png
    } else {
        match roll % 20 {
            0..=4 => Kind::Docx,
            5..=9 => Kind::Xlsx,
            10..=14 => Kind::Pdf,
            15 | 16 => Kind::Txt,
            17 => Kind::Csv,
            _ => Kind::Png,
        }
    };
    let (title, bytes) = match kind {
        Kind::Docx => {
            let t = titled(&mut rng, DOCS, place, year);
            let body = paragraphs(&mut rng, 6, 30);
            let bytes = docx(&t, &body, author, &stamp_iso);
            (t, bytes)
        }
        Kind::Xlsx => {
            let t = titled(&mut rng, SHEETS, place, year);
            let rows = rng.range(25, 220);
            let bytes = xlsx(&t, &ledger(&mut rng, today, rows), author, &stamp_iso);
            (t, bytes)
        }
        Kind::Pdf => {
            let t = titled(&mut rng, PDFS, place, year);
            let mut lines = vec![format!("Date: {} {} {}", made.d, MONTHS[made.m as usize - 1], made.y), format!("Reference: {}-{}", rng.range(1000, 9999), rng.range(1000, 9999)), String::new()];
            for p in paragraphs(&mut rng, 1, 3) {
                lines.extend(wrap(&p, 95));
                lines.push(String::new());
            }
            let rows = rng.range(8, 30);
            for r in ledger(&mut rng, today, rows) {
                lines.push(format!("{}   {:<24} {:<14} {:>10}", r[0], r[1], r[2], r[3]));
            }
            let bytes = pdf(&t, &lines, &stamp_pdf);
            (t, bytes)
        }
        Kind::Png => {
            let t = if place == Place::First {
                format!("{}{:02}{:02}_{:02}{:02}{:02}", made.y, made.m, made.d, rng.range(7, 22), rng.below(60), rng.below(60))
            } else {
                format!("Screenshot {} {:02}{:02}{:02}", made.iso(), rng.range(7, 22), rng.below(60), rng.below(60))
            };
            (t, png(&mut rng))
        }
        Kind::Txt => {
            let t = titled(&mut rng, NOTES, place, year);
            let text = notes_text(&mut rng, &t, today);
            (t, text.into_bytes())
        }
        Kind::Csv => {
            let t = titled(&mut rng, EXPORTS, place, year);
            let rows = rng.range(30, 300);
            let text = csv_text(&ledger(&mut rng, today, rows));
            (t, text.into_bytes())
        }
    };
    Bait { name: format!("{title}.{}", kind.extension()), kind, bytes }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_765_000_000_000;

    fn all() -> Vec<Bait> {
        (0..60).map(|i| make(b"secret", r"C:\Users\Ann\Documents", i % 4, i / 4, i % 7 == 0, "Ann", NOW)).collect()
    }

    #[test]
    fn makes_valid_files_of_every_kind() {
        let baits = all();
        for kind in [Kind::Docx, Kind::Xlsx, Kind::Pdf, Kind::Png, Kind::Txt, Kind::Csv] {
            assert!(baits.iter().any(|b| b.kind == kind), "no {kind:?} in {:?}", baits.iter().map(|b| &b.name).collect::<Vec<_>>());
        }
        for b in &baits {
            assert!(valid(b.kind, &b.bytes), "{} is not valid", b.name);
            assert!(b.name.ends_with(b.kind.extension()) && !b.name.starts_with(['$', '!', '~', '.']), "{}", b.name);
            assert!(b.bytes.len() > 300 && (b.bytes.len() as u64) < MAX_SIZE, "{} is {} bytes", b.name, b.bytes.len());
        }
    }

    #[test]
    fn same_seed_same_file_other_seed_other_file() {
        let a = make(b"one", r"D:\", 2, 0, false, "", NOW);
        let b = make(b"one", r"d:\", 2, 0, false, "", NOW);
        let c = make(b"two", r"D:\", 2, 0, false, "", NOW);
        assert_eq!((a.name.as_str(), &a.bytes), (b.name.as_str(), &b.bytes));
        assert_ne!(a.bytes, c.bytes);
        assert_ne!(make(b"one", r"D:\", 2, 1, false, "", NOW).bytes, a.bytes);
    }

    #[test]
    fn first_and_last_slots_sort_to_the_edges() {
        for g in 0..20 {
            let first = make(b"seed", r"C:\x", 0, g, false, "", NOW).name;
            let last = make(b"seed", r"C:\x", 1, g, false, "", NOW).name;
            assert!(first.starts_with(|c: char| c.is_ascii_digit()), "{first}");
            assert!(last.to_uppercase().as_str() >= "S", "{last}");
        }
    }

    #[test]
    fn scrambled_bytes_are_caught() {
        for b in all() {
            let sha = sha256_hex(&b.bytes);
            assert_eq!(judge(b.kind, &sha, &b.bytes), State::Same);
            let mut xored = b.bytes.clone();
            for (i, x) in xored.iter_mut().enumerate() {
                *x ^= [0xA7, 0x3C, 0xD1, 0x58][i % 4];
            }
            assert_eq!(judge(b.kind, &sha, &xored), State::Scrambled, "{}", b.name);
            if matches!(b.kind, Kind::Txt | Kind::Csv) {
                continue;
            }
            assert_eq!(judge(b.kind, &sha, &b.bytes[..b.bytes.len() / 2]), State::Scrambled, "{} cut in half", b.name);
            if matches!(b.kind, Kind::Docx | Kind::Xlsx | Kind::Png) {
                let mut middle = b.bytes.clone();
                let at = middle.len() / 2;
                for x in &mut middle[at..at + 64] {
                    *x = x.wrapping_mul(31).wrapping_add(7) ^ 0x80;
                }
                assert_eq!(judge(b.kind, &sha, &middle), State::Scrambled, "{} with a scrambled middle", b.name);
            }
        }
    }

    #[test]
    fn edits_that_keep_the_format_are_not_attacks() {
        let txt = (0..200).map(|i| make(b"s", r"C:\t", 3, i, false, "", NOW)).find(|b| b.kind == Kind::Txt).expect("a text bait");
        let mut edited = txt.bytes.clone();
        edited.extend(b"Buy more coffee\r\n");
        assert_eq!(judge(Kind::Txt, &sha256_hex(&txt.bytes), &edited), State::Edited);
        let ole = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0];
        assert_eq!(judge(Kind::Docx, "x", &ole), State::Edited);
        assert!(text_ok(b""));
    }

    #[test]
    fn dates_are_right() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_454), (2026, 1, 1));
        assert_eq!(civil(19_782), (2024, 2, 29));
    }
}
