use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidatorKind {
    Luhn,
    UsSsn,
    UsAbaRouting,
    Iban,
    UsNpi,
    UsDea,
}

impl ValidatorKind {
    pub fn validate(self, matched: &str) -> bool {
        match self {
            Self::Luhn => validate_luhn(matched),
            Self::UsSsn => validate_us_ssn(matched),
            Self::UsAbaRouting => validate_us_aba_routing(matched),
            Self::Iban => validate_iban(matched),
            Self::UsNpi => validate_us_npi(matched),
            Self::UsDea => validate_us_dea(matched),
        }
    }

    /// Whether a match must not be bounded immediately by another ASCII digit
    /// (prevents slicing a 9/10/16-digit identifier out of a longer number).
    pub fn requires_non_digit_boundary(self) -> bool {
        matches!(
            self,
            Self::Luhn | Self::UsSsn | Self::UsAbaRouting | Self::UsNpi
        )
    }
}

fn extract_ascii_digits(input: &str) -> Vec<u8> {
    input
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect()
}

fn luhn_checksum_valid(digits: &[u8]) -> bool {
    if digits.is_empty() {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn validate_luhn(matched: &str) -> bool {
    let digits = extract_ascii_digits(matched);
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    luhn_checksum_valid(&digits)
}

fn validate_us_ssn(matched: &str) -> bool {
    let digits = extract_ascii_digits(matched);
    if digits.len() != 9 {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    if digits == [1, 2, 3, 4, 5, 6, 7, 8, 9] || digits == [0, 7, 8, 0, 5, 1, 1, 2, 0] {
        return false;
    }
    let area = u16::from(digits[0]) * 100 + u16::from(digits[1]) * 10 + u16::from(digits[2]);
    let group = u16::from(digits[3]) * 10 + u16::from(digits[4]);
    let serial = u16::from(digits[5]) * 1000
        + u16::from(digits[6]) * 100
        + u16::from(digits[7]) * 10
        + u16::from(digits[8]);

    if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
        return false;
    }
    true
}

fn validate_us_aba_routing(matched: &str) -> bool {
    let digits = extract_ascii_digits(matched);
    if digits.len() != 9 {
        return false;
    }
    let prefix = digits[0] * 10 + digits[1];
    let valid_prefix = matches!(prefix, 1..=12 | 21..=32 | 61..=72 | 80);
    if !valid_prefix {
        return false;
    }
    let d: Vec<u32> = digits.into_iter().map(u32::from).collect();
    let sum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8]);
    sum.is_multiple_of(10)
}

fn validate_iban(matched: &str) -> bool {
    let cleaned: Vec<u8> = matched
        .bytes()
        .filter(|b| *b != b' ' && *b != b'-')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if !(15..=34).contains(&cleaned.len()) {
        return false;
    }
    if !cleaned[0].is_ascii_uppercase()
        || !cleaned[1].is_ascii_uppercase()
        || !cleaned[2].is_ascii_digit()
        || !cleaned[3].is_ascii_digit()
    {
        return false;
    }
    if !cleaned[4..].iter().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }

    let mut remainder: u32 = 0;
    for &b in cleaned[4..].iter().chain(cleaned[..4].iter()) {
        if b.is_ascii_digit() {
            remainder = (remainder * 10 + u32::from(b - b'0')) % 97;
        } else {
            let val = u32::from(b - b'A') + 10;
            remainder = (remainder * 100 + val) % 97;
        }
    }
    remainder == 1
}

fn validate_us_npi(matched: &str) -> bool {
    let digits = extract_ascii_digits(matched);
    if digits.len() != 10 {
        return false;
    }
    if digits[0] != 1 && digits[0] != 2 {
        return false;
    }
    // Prepend ISO 80840 health application + US country code prefix
    let mut prefixed = Vec::with_capacity(15);
    prefixed.extend_from_slice(&[8, 0, 8, 4, 0]);
    prefixed.extend_from_slice(&digits);
    luhn_checksum_valid(&prefixed)
}

fn validate_us_dea(matched: &str) -> bool {
    let cleaned: Vec<u8> = matched
        .bytes()
        .filter(|b| *b != b' ' && *b != b'-')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if cleaned.len() != 9 {
        return false;
    }
    if !matches!(cleaned[0], b'A' | b'B' | b'F' | b'M' | b'G' | b'P' | b'R') {
        return false;
    }
    if !(cleaned[1].is_ascii_uppercase() || cleaned[1] == b'9') {
        return false;
    }
    if !cleaned[2..].iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let d: Vec<u32> = cleaned[2..].iter().map(|&b| u32::from(b - b'0')).collect();
    let sum = (d[0] + d[2] + d[4]) + 2 * (d[1] + d[3] + d[5]);
    sum % 10 == d[6]
}

#[cfg(test)]
mod tests {
    use super::ValidatorKind;

    #[test]
    fn validates_luhn_credit_cards() {
        assert!(ValidatorKind::Luhn.validate("4532-0151-1283-0366"));
        assert!(ValidatorKind::Luhn.validate("4111111111111111"));
        assert!(!ValidatorKind::Luhn.validate("4111111111111112"));
        assert!(!ValidatorKind::Luhn.validate("0000-0000-0000-0000"));
        assert!(!ValidatorKind::Luhn.validate("123456789012")); // too short
    }

    #[test]
    fn validates_us_ssn_structural_rules() {
        assert!(ValidatorKind::UsSsn.validate("123-45-6780"));
        assert!(ValidatorKind::UsSsn.validate("899-12-3456"));
        assert!(!ValidatorKind::UsSsn.validate("000-12-3456"));
        assert!(!ValidatorKind::UsSsn.validate("666-12-3456"));
        assert!(!ValidatorKind::UsSsn.validate("900-12-3456"));
        assert!(!ValidatorKind::UsSsn.validate("123-00-3456"));
        assert!(!ValidatorKind::UsSsn.validate("123-45-0000"));
        assert!(!ValidatorKind::UsSsn.validate("111-11-1111"));
        assert!(!ValidatorKind::UsSsn.validate("123-45-6789"));
        assert!(!ValidatorKind::UsSsn.validate("078-05-1120"));
    }

    #[test]
    fn validates_us_aba_routing_numbers() {
        assert!(ValidatorKind::UsAbaRouting.validate("021000021")); // JPMorgan Chase
        assert!(ValidatorKind::UsAbaRouting.validate("121000358")); // Bank of America
        assert!(!ValidatorKind::UsAbaRouting.validate("021000022"));
        assert!(!ValidatorKind::UsAbaRouting.validate("991000021")); // invalid prefix
    }

    #[test]
    fn validates_iban_mod97() {
        assert!(ValidatorKind::Iban.validate("DE89 3704 0044 0532 0130 00"));
        assert!(ValidatorKind::Iban.validate("GB29 NWBK 6016 1331 9268 19"));
        assert!(!ValidatorKind::Iban.validate("DE89 3704 0044 0532 0130 01"));
        assert!(!ValidatorKind::Iban.validate("US89370400440532"));
    }

    #[test]
    fn validates_us_npi_with_80840_prefix() {
        assert!(ValidatorKind::UsNpi.validate("1234567893")); // valid standard CMS example
        assert!(ValidatorKind::UsNpi.validate("1003000126"));
        assert!(!ValidatorKind::UsNpi.validate("1234567890"));
        assert!(!ValidatorKind::UsNpi.validate("3234567893")); // must start with 1 or 2
    }

    #[test]
    fn validates_us_dea_prescriber_checksum() {
        // d1+d3+d5 = 1+3+5 = 9; 2*(2+4+6) = 24; 33 % 10 = 3
        assert!(ValidatorKind::UsDea.validate("AB1234563"));
        assert!(ValidatorKind::UsDea.validate("F91234563"));
        assert!(!ValidatorKind::UsDea.validate("AB1234564"));
        assert!(!ValidatorKind::UsDea.validate("ZZ1234563"));
    }
}
