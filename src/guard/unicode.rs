//! Characters in committed file content that draw nothing.
//!
//! A message gets a whitelist and a file gets an invisible-character ban, and
//! the asymmetry is the whole design: real repositories commit CJK punctuation,
//! box drawing and emoji that are DATA. What no repository needs is a codepoint
//! that occupies a position and renders as nothing, because the only thing such
//! a character can do to a reader is hide.
//!
//! Refused:
//!
//! * `Cc` control characters other than tab and newline, including a carriage
//!   return, which is a line ending somebody's editor chose and not content.
//! * `Cf` format characters: zero-width space and joiner, the bidirectional
//!   overrides, the ones that reorder a line without changing its bytes.
//! * `Co` private use -- a Nerd Font glyph pasted out of a prompt, which renders
//!   as a box for everyone who does not have that font.
//! * `Zs` other than U+0020, `Zl` and `Zp`: a non-breaking space in a shell
//!   script is a space that is not a space.
//! * `Default_Ignorable_Code_Point`, Unicode's own name for a codepoint a
//!   renderer is told to draw as nothing.
//! * The invisible letters and marks that sit outside all of the above:
//!   U+3164 HANGUL FILLER is an `Lo`, U+034F COMBINING GRAPHEME JOINER is an
//!   `Mn`, and both draw nothing.
//! * U+2800 BRAILLE PATTERN BLANK, named on its own because it is a graphic
//!   character whose glyph is empty.
//!
//! In a PATH, and only there, one more thing: a letter from another script
//! drawn like the letters of the word it sits in (UTS #39 mixed-script
//! confusable detection, through `unicode-security`). A path is what somebody
//! searches by substring; file content is prose and data in every script, and
//! is not asked.
//!
//! A variation selector is allowed only where it is doing the job it exists
//! for -- choosing how a REAL character is drawn, where the reader sees that
//! choice.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use globset::{Glob, GlobMatcher};
use regex::Regex;
use unicode_script::{Script, UnicodeScript};
use unicode_security::MixedScript;

use super::scope;
use super::{Refusal, Request};
use crate::error::{Fatal, Result};
use crate::selection::{normalize_rel, not_text_paths};

/// A codepoint admitted, optionally only under one path glob.
struct Allowance {
    codepoint: char,
    under: Option<GlobMatcher>,
}

/// `U+00A0`, or `U+00A0:tests/fixtures/**`.
///
/// The glob half exists because an allowance repository-wide is a different
/// decision from an allowance for the one directory that holds captured
/// upstream markup, and only the second is usually meant.
fn parse_allowance(token: &str) -> Result<Allowance> {
    let (codepoint, glob) = match token.split_once(':') {
        Some((codepoint, glob)) => (codepoint, Some(glob.trim())),
        None => (token, None),
    };
    let allowed = parse_codepoint(codepoint)?;
    let under = match glob.filter(|glob| !glob.is_empty()) {
        Some(glob) => Some(
            Glob::new(glob)
                .map_err(|error| Fatal::new(format!("allow: glob {glob:?}: {error}")))?
                .compile_matcher(),
        ),
        None => None,
    };
    Ok(Allowance {
        codepoint: allowed,
        under,
    })
}

/// `U+00A0`: the codepoint half of an allowance.
///
/// Shared with the message guard, whose `allow` is only ever this half: a
/// message has no path for a glob to select.
pub(crate) fn parse_codepoint(token: &str) -> Result<char> {
    let codepoint = token.trim();
    let hex = codepoint
        .strip_prefix("U+")
        .or_else(|| codepoint.strip_prefix("u+"))
        .ok_or_else(|| {
            Fatal::new(format!(
                "allow expects a codepoint like U+3000, got {token:?}"
            ))
        })?;
    let value = u32::from_str_radix(hex, 16).map_err(|_| {
        Fatal::new(format!(
            "allow: {codepoint:?} is not a hexadecimal codepoint"
        ))
    })?;
    char::from_u32(value)
        .ok_or_else(|| Fatal::new(format!("allow: U+{value:04X} is not a character")))
}

/// Whether a character renders as nothing.
///
/// Shared with the commit-message guard, which bans everything this bans and
/// more besides.
///
/// Read from the Unicode properties, because the set grows with every release:
/// `Default_Ignorable_Code_Point` (UAX #44) names what a renderer is told to
/// draw as nothing, reserved code points included, so a character assigned
/// next year is covered the day `regex-syntax` carries it. `Cf` is added
/// because the interlinear annotation marks and the Egyptian hieroglyph format
/// controls are format characters that are not default-ignorable.
///
/// Two things are taken back out. A variation selector is default-ignorable
/// but is decided by [`selector_is_earned`], where it can be a licence. And a
/// handful of `Cf` characters are the prefix marks of Arabic, Syriac and
/// Brahmi numbers, which draw a visible sign; they are format characters by
/// category and not invisible by any reading.
pub(crate) fn is_invisible(character: char) -> bool {
    // A graphic character whose glyph is empty, so it is no property's member.
    if character == '\u{2800}' {
        return true;
    }
    if is_variation_selector(character) || is_visible_format(character) {
        return false;
    }
    ignorable().is_match(character.encode_utf8(&mut [0; 4]))
}

/// The two properties as one pattern, compiled on first use.
fn ignorable() -> &'static Regex {
    static IGNORABLE: OnceLock<Regex> = OnceLock::new();
    #[expect(
        clippy::expect_used,
        reason = "a literal pattern that compiles or does not, decided at the first call and not by any input"
    )]
    IGNORABLE.get_or_init(|| {
        Regex::new(r"^[\p{Default_Ignorable_Code_Point}\p{Cf}]$").expect("a fixed pattern")
    })
}

/// A `Cf` character that draws a sign: the number-prefix marks and the end of
/// ayah, which a reader sees.
const fn is_visible_format(character: char) -> bool {
    matches!(
        character as u32,
        0x0600..=0x0605 | 0x06DD | 0x070F | 0x0890 | 0x0891 | 0x08E2 | 0x110BD | 0x110CD
    )
}

const fn is_private_use(character: char) -> bool {
    let value = character as u32;
    matches!(value, 0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x0010_0000..=0x0010_FFFD)
}

/// A variation selector, and what it is entitled to follow.
///
/// Each family selects a presentation for a real character, which is why it is
/// admitted at all: the reader sees the choice. Following something that has no
/// such presentation, it is an invisible codepoint with a licence.
///
/// A selector is never a base. Every family's own codepoints pass the test
/// written for the character before them -- U+FE0F is above U+0080, and a
/// Mongolian selector is in the Mongolian script -- so one earned selector
/// would license the next without end, and a run of them is sixteen values a
/// position that draws nothing: a payload behind one emoji.
fn selector_is_earned(selector: char, base: Option<char>) -> bool {
    let Some(base) = base else {
        return false;
    };
    if is_variation_selector(base) {
        return false;
    }
    match selector as u32 {
        // U+FE0E and U+FE0F choose between the text and the emoji presentation.
        // Below U+0080 the answer is no, with one exception: the keycap
        // sequence, which is three codepoints and is checked as a sequence
        // below rather than here.
        //
        // U+FE00..U+FE0D are the remaining standardized variation selectors,
        // which answer the same question about the same range.
        0xFE00..=0xFE0F => (base as u32) >= 0x80,
        // U+E0100..U+E01EF are the IDEOGRAPHIC variation selectors. They choose
        // between the shapes of a Han ideograph, so following anything else --
        // a digit, a letter -- they are a codepoint with no visible effect.
        0xE0100..=0xE01EF => is_unified_ideograph(base),
        // Mongolian's free variation selectors.
        0x180B..=0x180D | 0x180F => base.script() == Script::Mongolian,
        _ => false,
    }
}

/// Whether a character is a variation selector of any family: the
/// standardized ones, Mongolian's, and the ideographic supplement. Whether one
/// is earned where it stands is [`draws_nothing`]'s question, not this one's.
pub(crate) const fn is_variation_selector(character: char) -> bool {
    matches!(
        character as u32,
        0xFE00..=0xFE0F | 0x180B..=0x180D | 0x180F | 0xE0100..=0xE01EF
    )
}

/// Whether a character is an ideograph proper, the base an ideographic
/// variation selector may follow.
///
/// The Han script, read from `unicode-script` because the CJK extensions grow
/// with Unicode (Extension I arrived in 15.0 and J in 17.0) and a range written
/// here stops at the last one somebody knew. The script also holds characters
/// that are not ideographs and for which the Ideographic Variation Database
/// (<https://www.unicode.org/ivd/>) registers no sequence, so the blocks they
/// sit in are taken back out: the radicals, the iteration mark and the numeral
/// U+3005..U+3007, the Hangzhou numerals and the CJK symbols of U+3021..U+303C,
/// and the Ideographic Symbols and Punctuation block. Those blocks are closed
/// and hold nothing else, which is why they are written here and the
/// ideographs are not. Every base the registry holds is in the remainder.
///
/// The general category would say the same without the ranges, but the tables
/// `regex` carries lag the script table, and an ideograph the category does not
/// yet know would be refused.
fn is_unified_ideograph(character: char) -> bool {
    !matches!(
        character as u32,
        0x2E80..=0x2FDF | 0x3005..=0x3007 | 0x3021..=0x303C | 0x16FE0..=0x16FFF
    ) && character.script() == Script::Han
}

/// Whether this position is the selector inside a keycap sequence.
///
/// `1<U+FE0F><U+20E3>` is the ASCII exception, and it is a licence only when the
/// U+20E3 is actually there: `port: 80<VS16>80` is not a keycap and must stay
/// refused. The sequence ENDS at the mark, which does not become a carrier in
/// its turn -- U+20E3 has no variation sequence of its own.
fn is_keycap(base: Option<char>, selector: char, next: Option<char>) -> bool {
    selector as u32 == 0xFE0F
        && next == Some('\u{20E3}')
        && base.is_some_and(|base| base.is_ascii_digit() || base == '#' || base == '*')
}

/// Whether a character, where it stands, draws nothing.
///
/// A control other than tab and newline, everything [`is_invisible`] names,
/// and a variation selector that is not choosing how the character before it
/// is drawn. The whole of what the message guard refuses on every surface, and
/// the part of [`refused`] that is about hiding rather than about a file's
/// hygiene: private use and the non-space spaces are visible, and a message is
/// not refused for them.
pub(crate) fn draws_nothing(character: char, base: Option<char>, next: Option<char>) -> bool {
    if character == '\t' || character == '\n' {
        return false;
    }
    if is_variation_selector(character) {
        return !(selector_is_earned(character, base) || is_keycap(base, character, next));
    }
    character.is_control() || is_invisible(character)
}

/// One letter inside a word that is drawn like a letter of the word's other
/// script: the Cyrillic `a` in a Latin word, which is a different word to a
/// substring search and the same word to a reader.
pub(crate) struct Lookalike {
    /// The character's position in the line, counted in characters from zero.
    pub(crate) column: usize,
    pub(crate) character: char,
    /// The script the character was taken from.
    pub(crate) from: Script,
    /// The script the rest of the word is written in.
    pub(crate) among: Script,
}

impl Lookalike {
    /// `U+0430 CYRILLIC SMALL LETTER A, a Cyrillic letter in a Latin word`.
    ///
    /// The NAME, because the glyph is the one thing that does not tell a reader
    /// anything: it looks exactly like the letter it replaced.
    pub(crate) fn describe(&self) -> String {
        format!(
            "U+{:04X} {}, a {} letter in a {} word",
            self.character as u32,
            unicode_names2::name(self.character)
                .map_or_else(|| String::from("UNKNOWN"), |name| name.to_string()),
            self.from.full_name(),
            self.among.full_name(),
        )
    }
}

/// The mixed-script confusables in one line, word by word.
///
/// UTS #39, sections 4 and 5, through `unicode-security`, which carries the
/// confusable table and the resolved script sets: a word is a maximal run of
/// letters and the marks on them, and a word is a finding only when it is not
/// single-script AND a letter from its minority script is drawn like a letter
/// of its majority's.
///
/// The East Asian scripts are one writing system here, as UTS #39's augmented
/// sets make them: kanji with kana is Japanese, kanji with Hangul is Korean,
/// and kanji with Bopomofo is Chinese, so none of those is a mixed word. And
/// because those languages are written without spaces, a run of East Asian
/// letters and a run of anything else are two words where they meet: `API`
/// run into a kanji compound is two single-script words, not one mixed one,
/// and a script boundary between Latin and kanji is not a lookalike.
///
/// Except for a letter at that boundary which is itself drawn as the other
/// side's script. U+3007 IDEOGRAPHIC NUMBER ZERO is Han, and its skeleton is
/// a Latin `O`. A run of such letters is read by `reading_scripts`, by two
/// rules in order:
///
/// 1. Before a letter of the script it is drawn as, it joins that word,
///    whatever came before it: U+3007 + `K`, `g` + U+3007 + `od`, U+4EF6 +
///    U+3007 + `K`, and U+4E8C + U+3007 + `K`, because U+3007 + `K` is the
///    disguise even after a kanji numeral.
/// 2. Otherwise it is read with the letter before it, when it is drawn as
///    that letter's script: `TOD` + U+3007 + U+4E00 U+89A7, `HELL` + U+3007
///    U+3007, and `g` + U+3007 + a Cyrillic `o` are refused. After a kanji,
///    a kana, a Hangul letter, a Cyrillic or Greek letter, a digit, or
///    nothing, it stays Han, so a kanji numeral carrying it never crosses.
///
/// `lookalikes_in_word` then judges each word whole, counting each letter as
/// the script it is read as. A U+3007 read as Latin is refused, and a
/// Cyrillic or Greek letter beside it named, only when Latin wins or ties the
/// word's script vote. In a Cyrillic- or Greek-majority word (a
/// Cyrillic-spelled `exec` + U+3007 + `t`) U+3007 is not named, by the same
/// majority-vote limit that lets an all-Cyrillic lookalike of `execot` pass.
pub(crate) fn lookalikes(line: &str) -> Vec<Lookalike> {
    let mut found = Vec::new();
    let mut word: Vec<char> = Vec::new();
    let mut voices: Vec<Option<Script>> = Vec::new();
    let mut start = 0usize;
    // Whether the word so far reads as East Asian, once a letter has said so.
    // A mark, or a letter no script owns, stays with the word it is in.
    let mut side: Option<bool> = None;
    // A trailing space closes the last word, so the loop has one exit.
    let characters: Vec<char> = line.chars().chain(std::iter::once(' ')).collect();
    let reading = reading_scripts(&characters);
    for (index, (&character, script)) in characters.iter().zip(reading).enumerate() {
        let east_asian = script.map(is_east_asian);
        let crossing = side.is_some() && east_asian.is_some() && east_asian != side;
        if !word.is_empty() && (!in_a_word(character) || crossing) {
            found.extend(lookalikes_in_word(&word, &voices, start));
            word.clear();
            voices.clear();
            side = None;
        }
        if in_a_word(character) {
            if word.is_empty() {
                start = index;
            }
            word.push(character);
            voices.push(script);
            side = east_asian.or(side);
        }
    }
    found
}

/// The script each character of a line is READ as, for splitting a word at
/// an East Asian boundary; `None` for a character no script owns.
///
/// A letter's own script, except in a run of letters drawn as the other
/// side's script, which `lookalikes` documents rule by rule. A run is decided
/// whole, against the first letter after it and the last letter before it in
/// the same word, so `HELL` + U+3007 U+3007 reads both as Latin.
fn reading_scripts(characters: &[char]) -> Vec<Option<Script>> {
    let mut reading: Vec<Option<Script>> = characters.iter().map(|&c| own_script(c)).collect();
    // The script of the last letter before this point in the current word.
    let mut before: Option<Script> = None;
    let mut position = 0usize;
    while let Some(&character) = characters.get(position) {
        if !in_a_word(character) {
            before = None;
            position += 1;
            continue;
        }
        if !drawn_across(character) {
            before = own_script(character).or(before);
            position += 1;
            continue;
        }
        // The run: every letter drawn across from here, through marks, up
        // to the first letter that is not -- the run's next letter.
        let mut run: Vec<usize> = Vec::new();
        let mut next: Option<char> = None;
        let mut end = position;
        for (offset, &later) in characters.iter().enumerate().skip(position) {
            if !in_a_word(later) {
                break;
            }
            if own_script(later).is_none() {
                continue;
            }
            if drawn_across(later) {
                run.push(offset);
                end = offset;
            } else {
                next = Some(later);
                break;
            }
        }
        let members: Vec<char> = run
            .iter()
            .filter_map(|&offset| characters.get(offset).copied())
            .collect();
        let read = next
            .and_then(own_script)
            .filter(|&script| all_drawn_as(&members, script))
            .or_else(|| before.filter(|&script| all_drawn_as(&members, script)));
        if let Some(read) = read {
            for &offset in &run {
                if let Some(slot) = reading.get_mut(offset) {
                    *slot = Some(read);
                }
            }
        }
        position = end + 1;
    }
    reading
}

fn own_script(character: char) -> Option<Script> {
    Some(character.script()).filter(|&script| names_a_script(script))
}

/// Whether a letter is drawn as a letter of a script on the other side of
/// the East Asian boundary from its own: U+3007, drawn as a Latin `O`.
fn drawn_across(character: char) -> bool {
    let Some(own) = own_script(character) else {
        return false;
    };
    skeleton_of(character).into_iter().any(|part| {
        own_script(part).is_some_and(|script| {
            is_east_asian(script) != is_east_asian(own) && drawn_as(character, script)
        })
    })
}

/// Whether every letter of a run is drawn as `script`, across the boundary.
fn all_drawn_as(members: &[char], script: Script) -> bool {
    members.iter().all(|&member| {
        own_script(member).is_some_and(|own| is_east_asian(own) != is_east_asian(script))
            && drawn_as(member, script)
    })
}

/// The scripts UTS #39's augmented sets join into one writing system: Han
/// with kana (Jpan), with Hangul (Kore), with Bopomofo (Hanb).
const fn is_east_asian(script: Script) -> bool {
    matches!(
        script,
        Script::Han | Script::Hiragana | Script::Katakana | Script::Hangul | Script::Bopomofo
    )
}

/// A letter, or a mark riding on one. A combining accent is `Inherited` and
/// not alphabetic, and splitting a word at it would turn `e` + U+0301 into
/// two words that are each single-script.
fn in_a_word(character: char) -> bool {
    character.is_alphabetic() || character.script() == Script::Inherited
}

/// Whether a script property names a script at all. `Common`, `Inherited` and
/// `Unknown` are the property's answer for a character no script owns.
const fn names_a_script(script: Script) -> bool {
    !matches!(script, Script::Common | Script::Inherited | Script::Unknown)
}

/// The UTS #39 skeleton of one character.
fn skeleton_of(character: char) -> Vec<char> {
    let mut buffer = [0u8; 4];
    unicode_security::skeleton(character.encode_utf8(&mut buffer)).collect()
}

/// Whether `character` is drawn as a letter of `script`: its skeleton is not
/// itself, holds at least one letter OF that script, and nothing from a third.
///
/// The "at least one" is the whole difference between a lookalike and a
/// shape. U+4E00 (the kanji for one) skeletons to U+30FC, a prolonged sound
/// mark no script owns, and a skeleton made only of such characters is drawn
/// like nothing in particular -- it would otherwise be "drawn as" every
/// script there is.
fn drawn_as(character: char, script: Script) -> bool {
    let skeleton = skeleton_of(character);
    skeleton != [character]
        && skeleton.iter().any(|part| part.script() == script)
        && skeleton
            .iter()
            .all(|&part| part.script() == script || !names_a_script(part.script()))
}

/// The script the word is written in, against which the rest is judged.
///
/// The majority by count. On a tie the side that is the PROTOTYPE wins: in
/// `ok` spelt with a Cyrillic `o` (one letter each), the Cyrillic letter is
/// the one drawn as a Latin letter, so Latin is the word's script and the
/// Cyrillic `o` is the finding -- and a word whose two halves are equally long
/// is not let through for being balanced. With no such side, the first seen.
fn script_of_word(word: &[char], voices: &[Option<Script>]) -> Option<Script> {
    let mut counts: Vec<(Script, usize)> = Vec::new();
    // Each letter votes for the script it is READ as (`reading_scripts`):
    // U+3007 read as Latin is a Latin vote, so `Z` + U+3007 U+3007 is a
    // Latin word, and in a Cyrillic-and-Latin word the zero counts on the
    // Latin side.
    for &script in voices.iter().flatten() {
        match counts.iter_mut().find(|(seen, _)| *seen == script) {
            Some((_, count)) => *count += 1,
            None => counts.push((script, 1)),
        }
    }
    let most = counts.iter().map(|&(_, count)| count).max()?;
    let tied: Vec<Script> = counts
        .iter()
        .filter(|&&(_, count)| count == most)
        .map(|&(script, _)| script)
        .collect();
    tied.iter()
        .copied()
        .find(|&candidate| {
            word.iter().any(|&other| {
                names_a_script(other.script())
                    && other.script() != candidate
                    && drawn_as(other, candidate)
            })
        })
        .or_else(|| tied.first().copied())
}

fn lookalikes_in_word(word: &[char], voices: &[Option<Script>], offset: usize) -> Vec<Lookalike> {
    let spelled: String = word.iter().collect();
    if spelled.as_str().is_single_script() {
        return Vec::new();
    }
    // A word of East Asian letters only is one writing system (see
    // `lookalikes`), whichever of its scripts each letter carries.
    if word
        .iter()
        .all(|character| !names_a_script(character.script()) || is_east_asian(character.script()))
    {
        return Vec::new();
    }
    let Some(among) = script_of_word(word, voices) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for (index, &character) in word.iter().enumerate() {
        let from = character.script();
        if !names_a_script(from) || from == among {
            continue;
        }
        // Either way round. The Cyrillic `a` in a Latin word is drawn as a
        // Latin letter; the Latin `a` in a Cyrillic word is the prototype the
        // Cyrillic letters around it are drawn as, which is the same disguise
        // seen from the other side.
        let disguised = drawn_as(character, among)
            || (skeleton_of(character) == [character]
                && unicode_security::is_potential_mixed_script_confusable_char(character)
                && word
                    .iter()
                    .any(|&other| other.script() == among && drawn_as(other, from)));
        if disguised {
            found.push(Lookalike {
                column: offset + index,
                character,
                from,
                among,
            });
        }
    }
    found
}

fn refused(character: char, base: Option<char>, next: Option<char>) -> bool {
    if character == '\t' || character == '\n' || character == ' ' {
        return false;
    }
    if draws_nothing(character, base, next) || is_private_use(character) {
        return true;
    }
    // Zs other than U+0020, plus Zl and Zp.
    if character.is_whitespace() && character != ' ' {
        return true;
    }
    false
}

pub(crate) fn in_files(request: &Request<'_>) -> Result<Option<Refusal>> {
    let allowances: Vec<Allowance> = request
        .rule
        .allow()
        .iter()
        .map(|token| parse_allowance(token))
        .collect::<Result<Vec<Allowance>>>()?;

    let blobs = scope::blobs(
        request.root,
        request.stage,
        request.push_refs,
        request.push_source,
        request.remote_name,
    )?;
    // The same declaration `uphold scan` reads, from the same place, because a
    // file the repository declares is not text is one file with one answer and
    // not two. It said so at the tree seam and refused at this one: a captured
    // page kept byte-for-byte in the encoding its venue served -- the use
    // `not_text_paths` names -- was skipped by the scan and made every commit
    // touching it exit 2 here, and `.gitattributes` is one of the three cures
    // the reference names for exactly that.
    //
    // The NUL test below keeps its job, which is a different one: it is the
    // guess about bytes NOBODY declared. A declaration is not a guess, and
    // where there is one it answers first. A `.gitattributes` that could not be
    // read leaves the list empty and the reason set, and then the refusal
    // stands with that reason attached -- an unanswered question is not a
    // declaration that a file is fine to skip.
    let (not_text, unmeasured) = not_text_paths(request.root);
    let declared_not_text: BTreeSet<&str> =
        not_text.iter().map(|path| normalize_rel(path)).collect();
    let mut skipped: Vec<&str> = Vec::new();
    let mut findings: Vec<String> = Vec::new();
    let mut looked = 0usize;

    for blob in &blobs {
        // `[rule.files]` is optional on a built-in and not refused when
        // written, so an `exclude` here used to parse and do nothing. `allow`
        // scopes a CODEPOINT to a path; this scopes the search itself, and both
        // were documented as available.
        if !scope::in_file_scope(request.rule, &blob.path)? {
            continue;
        }
        // THE NAME, before anything is opened and whatever the content turns
        // out to be. A filename is committed text: it is read by reviewers, by
        // importers and by build rules, and a zero-width space in one is the
        // same attack in the one place nobody thinks to look. It is also the
        // only thing a gitlink has here -- the submodule's content is its own
        // repository's business, and its guards run there.
        findings.extend(scan_name(&blob.path, &allowances));
        if !blob.has_content() {
            continue;
        }
        // After the name and before the bytes. The name is committed text
        // whatever the content is declared to be.
        if let Some(path) = declared_not_text.get(normalize_rel(&blob.path)) {
            skipped.push(path);
            continue;
        }
        let bytes = scope::read(request.root, blob)?;
        match scope::decode(&bytes) {
            scope::Decoded::Text(text) => {
                looked += 1;
                findings.extend(scan(&text, &blob.path, &allowances));
            }
            // No lines for a character to hide in. The one skip this guard
            // makes, and it is made on the bytes.
            scope::Decoded::Binary => {}
            // Silently skipped before this, which is a file nobody read
            // reported as a file with nothing in it -- `explicit-unknown` by
            // name, in the guard that reports it about everyone else.
            scope::Decoded::Unreadable(why) => {
                let unknown = unmeasured.as_deref().unwrap_or(
                    "Declare it not text in .gitattributes, declare its charset with an \
                     `encoding` rule, or exclude it from this rule.",
                );
                return Err(Fatal::new(format!(
                    "{}: cannot be read as text ({why}); refusing to report it clean \
                     over content that was never examined. {unknown}",
                    blob.path
                )));
            }
        }
    }

    // Said on the way past, refusal or not, for the reason `not_text_paths`
    // gives about its own two answers: "we did not check these" and "these were
    // clean" must never look the same on the way out.
    if !skipped.is_empty() {
        eprintln!(
            "{}: {} path(s) skipped, declared not text in .gitattributes:\n{}",
            request.rule.id,
            skipped.len(),
            skipped.join("\n")
        );
    }
    if findings.is_empty() {
        return Ok(None);
    }
    Ok(Some(Refusal {
        id: request.rule.id.clone(),
        report: format!(
            "{}\n\n{looked} file(s) read. A character that draws nothing, or a letter \
             from another script inside a word of a path, cannot be seen in review. \
             Delete it or retype the name in one script, or admit it in the rule's \
             `allow` list -- `\"U+00A0:docs/captured/**\"` admits one codepoint under one \
             path.",
            findings.join("\n")
        ),
    }))
}

/// The codepoints admitted at one path.
fn granted_at(path: &str, allowances: &[Allowance]) -> BTreeSet<char> {
    allowances
        .iter()
        .filter(|allowance| {
            allowance
                .under
                .as_ref()
                .is_none_or(|glob| glob.is_match(path))
        })
        .map(|allowance| allowance.codepoint)
        .collect()
}

/// The path itself, judged as the committed text it is.
///
/// Stricter than the content rule in two ways. A tab and a newline, the two
/// characters the content rule exempts, are legal INSIDE a file and are never
/// legitimate in a path. And a word of a path that mixes a lookalike letter
/// from another script into it is refused, which the content is never asked
/// about -- see [`lookalikes`]. Everything else this guard refuses is
/// refused here for the same reasons, under the same `allow` list -- a
/// codepoint admitted under a glob is admitted in the names that glob matches.
fn scan_name(path: &str, allowances: &[Allowance]) -> Vec<String> {
    let characters: Vec<char> = path.chars().collect();
    let granted = granted_at(path, allowances);
    let mut findings = Vec::new();
    for (index, &character) in characters.iter().enumerate() {
        if granted.contains(&character) {
            continue;
        }
        let base = index
            .checked_sub(1)
            .and_then(|previous| characters.get(previous).copied());
        let next = characters.get(index + 1).copied();
        let offending = character == '\t' || character == '\n' || refused(character, base, next);
        if !offending {
            continue;
        }
        findings.push(format!(
            "{path}:1:{}: U+{:04X} {} in the FILE NAME",
            index + 1,
            character as u32,
            unicode_names2::name(character)
                .map_or_else(|| String::from("UNKNOWN"), |name| name.to_string()),
        ));
    }
    // A path is searched by substring, which is the one use a lookalike
    // defeats: `src/c\u{0430}che.rs` with a Cyrillic small a is a different file to
    // every tool and the same file to every reader. Each segment's words are
    // asked, and a `/` is never a letter, so no word spans two segments. The
    // CONTENT is not asked this: a file holds prose and data in every script,
    // and the content half of this rule stays the invisible ban it was.
    for lookalike in lookalikes(path) {
        if granted.contains(&lookalike.character) {
            continue;
        }
        findings.push(format!(
            "{path}:1:{}: {} in the FILE NAME",
            lookalike.column + 1,
            lookalike.describe(),
        ));
    }
    findings
}

fn scan(text: &str, path: &str, allowances: &[Allowance]) -> Vec<String> {
    let characters: Vec<char> = text.chars().collect();
    let mut findings = Vec::new();
    let mut line = 1usize;
    let mut column = 1usize;
    let granted: BTreeSet<char> = granted_at(path, allowances);

    for (index, &character) in characters.iter().enumerate() {
        if character == '\n' {
            line += 1;
            column = 1;
            continue;
        }
        let base = index
            .checked_sub(1)
            .and_then(|previous| characters.get(previous).copied());
        let next = characters.get(index + 1).copied();
        if refused(character, base, next) && !granted.contains(&character) {
            findings.push(format!(
                "{path}:{line}:{column}: U+{:04X} {}",
                character as u32,
                unicode_names2::name(character)
                    .map_or_else(|| String::from("UNKNOWN"), |name| name.to_string()),
            ));
        }
        column += 1;
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn findings(text: &str) -> Vec<String> {
        scan(text, "a.txt", &[])
    }

    #[test]
    fn a_zero_width_space_is_refused_and_located() {
        let found = findings("ab\u{200B}c\n");
        assert_eq!(found.len(), 1);
        assert!(found[0].starts_with("a.txt:1:3: U+200B"), "{found:?}");
    }

    #[test]
    fn ordinary_text_and_real_emoji_pass() {
        assert!(
            findings("hello\tworld\n日本語 ☕\n").is_empty(),
            "{:?}",
            findings("hello\tworld\n日本語 ☕\n")
        );
    }

    #[test]
    fn a_variation_selector_after_an_emoji_is_earned() {
        assert!(
            findings("\u{26A0}\u{FE0F}\n").is_empty(),
            "{:?}",
            findings("\u{26A0}\u{FE0F}\n")
        );
    }

    #[test]
    fn a_variation_selector_after_a_selector_is_not() {
        // One selector after the heart is the emoji presentation; the second
        // selects nothing, whichever family either is from.
        assert!(!draws_nothing(
            '\u{FE0F}',
            Some('\u{2764}'),
            Some('\u{FE01}')
        ));
        assert!(draws_nothing('\u{FE01}', Some('\u{FE0F}'), None));
        assert!(draws_nothing('\u{FE0F}', Some('\u{FE0F}'), None));
        assert!(!draws_nothing(
            '\u{180B}',
            Some('\u{1820}'),
            Some('\u{180C}')
        ));
        assert!(draws_nothing('\u{180C}', Some('\u{180B}'), None));
        assert!(draws_nothing('\u{E0100}', Some('\u{E0101}'), None));
    }

    #[test]
    fn a_variation_selector_after_ascii_is_not() {
        // `port: 80<VS16>80` is the case: an invisible codepoint with no
        // presentation to select.
        assert_eq!(findings("80\u{FE0F}80\n").len(), 1);
    }

    #[test]
    fn a_keycap_sequence_is_the_one_ascii_exception() {
        assert!(
            findings("1\u{FE0F}\u{20E3}\n").is_empty(),
            "{:?}",
            findings("1\u{FE0F}\u{20E3}\n")
        );
    }

    #[test]
    fn an_ideographic_selector_needs_an_ideograph() {
        assert!(
            findings("\u{845B}\u{E0100}\n").is_empty(),
            "{:?}",
            findings("\u{845B}\u{E0100}\n")
        );
        assert_eq!(findings("7\u{E0100}\n").len(), 1);
    }

    #[test]
    fn an_ideographic_selector_follows_the_newest_extensions() {
        // Extension I (2EBF0..2EE5D) and J (323B0..33479) are Han and are not in
        // any range written by hand before them.
        for base in ['\u{2EBF0}', '\u{2EE5D}', '\u{323B0}', '\u{33479}'] {
            let text = format!("{base}\u{E0100}\n");
            assert!(
                findings(&text).is_empty(),
                "{base:?}: {:?}",
                findings(&text)
            );
        }
    }

    #[test]
    fn an_ideographic_selector_is_not_earned_by_what_is_not_an_ideograph() {
        for base in [
            '\u{3005}',
            '\u{3006}',
            '\u{3007}',
            '\u{2F00}',
            '\u{16FE3}',
            '7',
        ] {
            let text = format!("{base}\u{E0100}\n");
            assert_eq!(findings(&text).len(), 1, "{base:?}");
        }
    }

    #[test]
    fn default_ignorable_code_points_the_old_ranges_missed_draw_nothing() {
        for value in [
            0x2065, 0xFFF0, 0xFFF8, 0x1BCA0, 0x1BCA3, 0x13430, 0x1343F, 0xE0080, 0xE00FF, 0xE01F0,
            0xE0FFF,
        ] {
            let character = char::from_u32(value).unwrap();
            assert!(is_invisible(character), "U+{value:04X}");
            assert_eq!(
                findings(&format!("a{character}b\n")).len(),
                1,
                "U+{value:04X}"
            );
        }
    }

    #[test]
    fn every_character_the_old_table_named_is_still_invisible() {
        for value in [
            0x3164, 0x115F, 0x1160, 0xFFA0, 0x034F, 0x17B4, 0x17B5, 0x2800, 0x00AD, 0x061C, 0x180E,
            0x200B, 0x200F, 0x202A, 0x202E, 0x2060, 0x2064, 0x2066, 0x206F, 0xFEFF, 0xFFF9, 0xFFFB,
            0x1D173, 0x1D17A, 0xE0000, 0xE007F,
        ] {
            assert!(
                is_invisible(char::from_u32(value).unwrap()),
                "U+{value:04X}"
            );
        }
    }

    #[test]
    fn a_format_character_that_draws_a_sign_stays_visible() {
        for value in [
            0x0600, 0x0605, 0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2, 0x110BD, 0x110CD,
        ] {
            assert!(
                !is_invisible(char::from_u32(value).unwrap()),
                "U+{value:04X}"
            );
        }
    }

    #[test]
    fn a_carriage_return_is_a_line_ending_and_not_content() {
        assert_eq!(findings("a\r\n").len(), 1);
    }

    #[test]
    fn a_non_breaking_space_is_a_space_that_is_not_a_space() {
        assert_eq!(findings("a\u{00A0}b\n").len(), 1);
    }

    #[test]
    fn an_allowance_may_be_scoped_to_a_path() {
        let allowances = vec![parse_allowance("U+00A0:docs/**").unwrap()];
        assert!(
            scan("a\u{00A0}b\n", "docs/page.md", &allowances).is_empty(),
            "{:?}",
            scan("a\u{00A0}b\n", "docs/page.md", &allowances)
        );
        assert_eq!(scan("a\u{00A0}b\n", "src/main.rs", &allowances).len(), 1);
    }

    #[test]
    fn an_allowance_grants_and_never_revokes() {
        // Adding an entry cannot tighten the guard on anybody else's file.
        let allowances = vec![parse_allowance("U+00A0").unwrap()];
        assert!(
            scan("a\u{00A0}b\n", "any.txt", &allowances).is_empty(),
            "{:?}",
            scan("a\u{00A0}b\n", "any.txt", &allowances)
        );
        assert_eq!(scan("a\u{200B}b\n", "any.txt", &allowances).len(), 1);
    }

    #[test]
    fn a_malformed_allowance_is_refused_with_its_own_message() {
        assert!(parse_allowance("00A0").is_err());
        assert!(parse_allowance("U+ZZZZ").is_err());
    }

    #[test]
    fn a_filename_is_committed_text_too() {
        // The half that did not survive the port. A zero-width space in a path
        // is read by reviewers, importers and build rules, and nothing here
        // looked at a path at all -- so the one place a reader cannot see the
        // character was the one place the guard did not check.
        let found = scan_name("docs/re\u{200B}adme.md", &[]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("U+200B"), "{found:?}");
        assert!(found[0].contains("FILE NAME"), "{found:?}");
        assert!(
            scan_name("docs/readme.md", &[]).is_empty(),
            "{:?}",
            scan_name("docs/readme.md", &[])
        );
    }

    #[test]
    fn a_tab_is_legal_in_a_file_and_never_in_a_path() {
        // The two characters the content rule exempts, which is why the path
        // cannot simply be handed to `scan`.
        assert!(findings("a\tb\n").is_empty(), "{:?}", findings("a\tb\n"));
        assert_eq!(scan_name("a\tb", &[]).len(), 1);
        assert_eq!(scan_name("a\nb", &[]).len(), 1);
    }

    #[test]
    fn an_allowance_scoped_to_a_path_reaches_that_paths_name() {
        let allowances = vec![parse_allowance("U+00A0:docs/**").unwrap()];
        assert!(
            scan_name("docs/a\u{00A0}b.md", &allowances).is_empty(),
            "{:?}",
            scan_name("docs/a\u{00A0}b.md", &allowances)
        );
        assert_eq!(scan_name("src/a\u{00A0}b.rs", &allowances).len(), 1);
    }

    #[test]
    fn a_lookalike_letter_in_a_path_segment_is_refused_and_named() {
        let found = scan_name("src/c\u{0430}che.rs", &[]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("src/c\u{0430}che.rs:1:6: U+0430"),
            "{found:?}"
        );
        assert!(found[0].contains("CYRILLIC SMALL LETTER A"), "{found:?}");
        assert!(
            found[0].contains("a Cyrillic letter in a Latin word"),
            "{found:?}"
        );
        // The allowance reaches it like any other codepoint.
        let allowances = vec![parse_allowance("U+0430").unwrap()];
        assert!(
            scan_name("src/c\u{0430}che.rs", &allowances).is_empty(),
            "{:?}",
            scan_name("src/c\u{0430}che.rs", &allowances)
        );
    }

    #[test]
    fn a_segment_in_each_script_is_not_a_lookalike() {
        for path in [
            "docs/\u{65E5}\u{672C}\u{8A9E}/readme.md",
            "docs/\u{043A}\u{044D}\u{0448}/readme.md",
            "docs/S\u{00E3}o-Paulo.md",
        ] {
            assert!(
                scan_name(path, &[]).is_empty(),
                "{path}: {:?}",
                scan_name(path, &[])
            );
        }
    }

    #[test]
    fn content_is_never_asked_about_lookalikes() {
        // The content half stays the invisible ban: a file holds prose in
        // every script, and a mixed word in it is data.
        assert!(
            findings("let c\u{0430}che = 1;\n").is_empty(),
            "{:?}",
            findings("let c\u{0430}che = 1;\n")
        );
    }

    #[test]
    fn a_lookalike_is_found_either_way_round_and_a_kanji_is_not_one() {
        // A Cyrillic letter in a Latin word, a Latin letter in a Cyrillic word.
        assert_eq!(lookalikes("c\u{0430}che").len(), 1);
        let latin_in_cyrillic = lookalikes("\u{043A}\u{043E}\u{0442}a\u{0441}");
        assert_eq!(latin_in_cyrillic.len(), 1, "{}", latin_in_cyrillic.len());
        assert_eq!(latin_in_cyrillic[0].character, 'a');
        // Latin run into a kanji compound is mixed, and nothing in it is drawn
        // like anything else.
        assert!(lookalikes("Rust\u{88FD}").is_empty());
        assert!(lookalikes("Dockerfile\u{3092}\u{4FEE}\u{6B63}").is_empty());
        // Kanji and kana together are single-script by UTS #39's augmented sets.
        assert!(lookalikes("\u{65E5}\u{672C}\u{30C6}\u{30B9}\u{30C8}").is_empty());
    }

    #[test]
    fn ordinary_east_asian_subjects_carry_no_lookalike() {
        // U+4E00 skeletons to a character no script owns, which is drawn as
        // no script; and a Latin run meeting kanji is two words, not one
        // mixed word.
        for line in [
            "API\u{4E00}\u{89A7}\u{3092}\u{8FFD}\u{52A0}",
            "CI\u{306E}\u{30CE}\u{30FC}\u{30C9}\u{6570}\u{3092}\u{5909}\u{66F4}",
            "PR\u{4E00}\u{89A7}",
            "\u{7D71}\u{4E00}API",
            "\u{65B0}\u{589E}\u{4E00}\u{4E2A}API",
            "JSON\u{4E00}\u{62EC}\u{51FA}\u{529B}",
            "README\u{306B}\u{4E00}\u{884C}\u{8FFD}\u{52A0}",
            "Webhook\u{4E00}\u{6642}\u{505C}\u{6B62}",
            "Docker\u{30CE}\u{30FC}\u{30C9}",
            "\u{D55C}\u{AD6D}\u{C5B4}API\u{6587}\u{66F8}",
            "API\u{BB38}\u{C11C} \u{CD94}\u{AC00}",
        ] {
            let found: Vec<String> = lookalikes(line).iter().map(Lookalike::describe).collect();
            assert!(found.is_empty(), "{line}: {found:?}");
        }
    }

    /// Every finding in `line` is U+3007, named, and there are `count`.
    fn zeros_found(line: &str, count: usize) {
        let found = lookalikes(line);
        let described: Vec<String> = found.iter().map(Lookalike::describe).collect();
        assert_eq!(found.len(), count, "{line}: {described:?}");
        assert!(
            described
                .iter()
                .all(|finding| finding.contains("IDEOGRAPHIC NUMBER ZERO")),
            "{line}: {described:?}"
        );
    }

    fn passes(line: &str) {
        let found: Vec<String> = lookalikes(line).iter().map(Lookalike::describe).collect();
        assert!(found.is_empty(), "{line}: {found:?}");
    }

    #[test]
    fn an_ideographic_zero_inside_a_latin_word_is_a_lookalike() {
        // Rule 1: before a Latin letter it joins that word, whatever came
        // before it -- kana, a kanji, a kanji numeral.
        for line in [
            "g\u{3007}od",
            "C\u{3007}DE",
            "\u{3007}K",
            "Fix the g\u{3007}od path",
            "\u{30DC}\u{30BF}\u{30F3}\u{3092}\u{3007}K\u{306B}\u{3059}\u{308B}",
            "\u{4EF6}\u{3007}K",
            "\u{4E8C}\u{3007}K",
        ] {
            zeros_found(line, 1);
        }
        // Rule 2: otherwise, after a Latin letter, it is read with that
        // letter -- before kanji, kana, Hangul, or nothing.
        for line in [
            "HELL\u{3007}",
            "TOD\u{3007}\u{4E00}\u{89A7}",
            "DEM\u{3007}\u{74B0}\u{5883}",
            "REP\u{3007}\u{8A2D}\u{5B9A}",
            "TOD\u{3007}\u{3092}\u{8FFD}\u{52A0}",
            "REP\u{3007}\u{306B}\u{8FFD}\u{52A0}",
            "DEM\u{3007}\u{30D3}\u{30EB}\u{30C9}",
            "HELL\u{3007}\u{BB38}\u{C11C}",
            "a\u{3007}\u{30A2}",
        ] {
            zeros_found(line, 1);
        }
        // A run is decided whole, so the second zero is not read as Han
        // for following the first.
        zeros_found("HELL\u{3007}\u{3007}", 2);
        zeros_found("Z\u{3007}\u{3007}", 2);
        // Before a Cyrillic or Greek letter it is not drawn as, it falls
        // back to the Latin letter before it, and the word stays whole.
        for line in ["g\u{3007}\u{043E}", "A\u{3007}\u{03B1}\u{0441}"] {
            let found = lookalikes(line);
            assert!(
                found.iter().any(|finding| finding.character == '\u{3007}'),
                "{line}: {:?}",
                found.iter().map(Lookalike::describe).collect::<Vec<_>>()
            );
        }
        // A kanji numeral carrying it, after a kanji or nothing, is one
        // writing system; and `API` run into a compound still splits.
        for line in [
            "\u{4E8C}\u{3007}\u{4E8C}\u{516D}\u{5E74}",
            "\u{4E8C}\u{3007}\u{4E8C}\u{516D}\u{5E74}API\u{4E00}\u{89A7}",
            "API\u{4E00}\u{89A7}\u{3092}\u{8FFD}\u{52A0}",
            "2026\u{5E74}\u{4E00}\u{3007}\u{6708}",
            "\u{5168}\u{3007}\u{4EF6}",
            "\u{4E8C}\u{3007}\u{3007}\u{3007}",
            "\u{3007}\u{4EF6}",
            "1\u{3007}\u{4EF6}",
        ] {
            passes(line);
        }
    }

    #[test]
    fn an_ideographic_zero_before_latin_is_refused_as_written() {
        // Before a Latin letter it is that word's `O` (rule 1), so the
        // placeholder U+3007 U+3007 before a product name and "zero GB" are
        // refused. These are the false positives `allow = ["U+3007"]` admits.
        zeros_found("\u{3007}\u{3007}API\u{3092}\u{4F7F}\u{3046}", 2);
        zeros_found("\u{3007}GB", 1);
        // After a Latin letter it is read with it (rule 2), so a numeral
        // glued to a Latin word -- "API, zero items" -- is refused too.
        zeros_found("API\u{3007}\u{4EF6}", 1);
        zeros_found("PR\u{3007}\u{56DE}", 1);
    }

    #[test]
    fn an_ideographic_zero_after_a_latin_word_is_read_with_it_before_any_compound() {
        // Common first kanji of a compound, which a counter list would have
        // let through.
        for line in [
            "DEM\u{3007}\u{65E5}\u{672C}\u{8A9E}",
            "DEM\u{3007}\u{672C}\u{756A}",
            "TOD\u{3007}\u{884C}",
            "REP\u{3007}\u{540D}\u{524D}",
            "REP\u{3007}\u{756A}\u{53F7}",
            "TOD\u{3007}\u{5206}\u{6790}",
            "TOD\u{3007}\u{6642}\u{9593}",
            "HELL\u{3007}\u{4EBA}\u{6C17}",
            "REP\u{3007}\u{5E74}\u{5EA6}",
            "G\u{3007}\u{5341}\u{5206}",
            "R\u{3007}\u{5E74}",
            "TOD\u{3007}\u{4EF6}",
        ] {
            zeros_found(line, 1);
        }
        // Everywhere else it is a numeral or a placeholder, and passes.
        for line in [
            "\u{7B2C}\u{3007}\u{7248}",
            "\u{3007}\u{6642}\u{3007}\u{5206}",
            "\u{5E73}\u{6210}\u{3007}\u{5E74}",
            "\u{3007}\u{3007}\u{682A}\u{5F0F}\u{4F1A}\u{793E}",
            "\u{3007}\u{3007}\u{3055}\u{3093}",
            "v1\u{3007}\u{3007}",
            "\u{3007}\u{4EF6}",
            "1\u{3007}\u{4EF6}",
        ] {
            passes(line);
        }
    }

    #[test]
    fn an_ideographic_zero_read_as_latin_votes_latin() {
        // A Cyrillic or Greek half the length of the word cannot outvote
        // a zero read as Latin: the tie makes Latin the word's script and
        // the letters drawn as Latin are named.
        for line in [
            "\u{0421}\u{041E}\u{3007}L",
            "\u{0430}\u{043E}\u{3007}d",
            "\u{03BF}\u{3007}d\u{03B1}",
        ] {
            let found = lookalikes(line);
            assert!(!found.is_empty(), "{line}: passed");
            assert!(
                found.iter().all(|finding| finding.among == Script::Latin),
                "{line}: {:?}",
                found.iter().map(Lookalike::describe).collect::<Vec<_>>()
            );
        }
        // And `Z` + U+3007 U+3007 is a Latin word naming both zeros.
        zeros_found("Z\u{3007}\u{3007}", 2);
    }

    #[test]
    fn a_tie_names_the_letter_drawn_as_the_other() {
        // A Cyrillic o and a Latin k, one letter each: the Cyrillic letter is
        // the disguise, whichever came first.
        for (line, character) in [
            ("\u{043E}k", '\u{043E}'),
            ("\u{0441}d", '\u{0441}'),
            ("\u{041E}K", '\u{041E}'),
            ("k\u{043E}", '\u{043E}'),
        ] {
            let found = lookalikes(line);
            assert_eq!(found.len(), 1, "{line}");
            assert_eq!(found[0].character, character, "{line}");
        }
    }

    #[test]
    fn a_greek_omicron_in_a_latin_word_is_a_lookalike() {
        let found = lookalikes("hell\u{03BF}");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].character, '\u{03BF}');
        assert!(found[0].describe().contains("GREEK SMALL LETTER OMICRON"));
    }

    #[test]
    fn a_utf16_file_is_read_rather_than_dismissed_as_binary() {
        // It is full of NUL bytes, so the binary test alone takes an ordinary
        // text file out of the scan while looking exactly like a skipped image.
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "a\u{200B}b".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let scope::Decoded::Text(text) = scope::decode(&bytes) else {
            unreachable!("a UTF-16 file with a byte-order mark is text");
        };
        assert_eq!(scan(&text, "a.txt", &[]).len(), 1);
    }
}
