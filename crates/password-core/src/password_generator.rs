//! OS-random password generation with unbiased selection and Fisher-Yates shuffle.

use zeroize::Zeroizing;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?";
const AMBIGUOUS: &[u8] = b"Il1O0";

#[derive(Debug, Clone, Copy)]
pub struct PasswordPolicy {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PasswordGeneratorError {
    InvalidLength,
    NoCharacterClasses,
    LengthTooShortForPolicy,
    RandomnessUnavailable,
}

impl std::fmt::Display for PasswordGeneratorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "Password length must be between 8 and 128 characters.",
            Self::NoCharacterClasses => "Select at least one character class.",
            Self::LengthTooShortForPolicy => {
                "Password length is too short for the selected character classes."
            }
            Self::RandomnessUnavailable => "Secure random number generation is unavailable.",
        })
    }
}

impl std::error::Error for PasswordGeneratorError {}

/// Generate a password using only the operating-system CSPRNG.
///
/// At least one character from every selected class is guaranteed. Character
/// selection and the final shuffle use rejection sampling to avoid modulo bias.
pub fn generate_password(
    policy: PasswordPolicy,
) -> Result<Zeroizing<String>, PasswordGeneratorError> {
    if !(8..=128).contains(&policy.length) {
        return Err(PasswordGeneratorError::InvalidLength);
    }

    let mut classes: Vec<&[u8]> = Vec::with_capacity(4);
    let selected = [
        (policy.lowercase, LOWERCASE),
        (policy.uppercase, UPPERCASE),
        (policy.digits, DIGITS),
        (policy.symbols, SYMBOLS),
    ];
    let filtered_classes: Vec<Vec<u8>> = selected
        .into_iter()
        .filter(|(enabled, _)| *enabled)
        .map(|(_, class)| {
            class
                .iter()
                .copied()
                .filter(|character| !policy.exclude_ambiguous || !AMBIGUOUS.contains(character))
                .collect()
        })
        .collect();
    for class in &filtered_classes {
        if class.is_empty() {
            return Err(PasswordGeneratorError::NoCharacterClasses);
        }
        classes.push(class.as_slice());
    }
    if classes.is_empty() {
        return Err(PasswordGeneratorError::NoCharacterClasses);
    }
    if policy.length < classes.len() {
        return Err(PasswordGeneratorError::LengthTooShortForPolicy);
    }

    let alphabet: Vec<u8> = classes
        .iter()
        .flat_map(|class| class.iter().copied())
        .collect();
    let mut output = Vec::with_capacity(policy.length);

    for class in &classes {
        output.push(class[random_below(class.len())?]);
    }
    while output.len() < policy.length {
        output.push(alphabet[random_below(alphabet.len())?]);
    }

    for index in (1..output.len()).rev() {
        let swap_index = random_below(index + 1)?;
        output.swap(index, swap_index);
    }

    // All character sets above are ASCII, so UTF-8 conversion cannot fail.
    let password = String::from_utf8(output).expect("password alphabet is ASCII");
    Ok(Zeroizing::new(password))
}

fn random_below(upper: usize) -> Result<usize, PasswordGeneratorError> {
    random_below_with(upper, |bytes| {
        getrandom::fill(bytes).map_err(|_| PasswordGeneratorError::RandomnessUnavailable)
    })
}

fn random_below_with(
    upper: usize,
    mut fill: impl FnMut(&mut [u8; 4]) -> Result<(), PasswordGeneratorError>,
) -> Result<usize, PasswordGeneratorError> {
    let upper = u32::try_from(upper).map_err(|_| PasswordGeneratorError::RandomnessUnavailable)?;
    if upper == 0 {
        return Err(PasswordGeneratorError::NoCharacterClasses);
    }
    let range = 1u64 << 32;
    let zone = range - (range % u64::from(upper));
    loop {
        let mut bytes = [0u8; 4];
        fill(&mut bytes)?;
        let value = u32::from_le_bytes(bytes);
        if u64::from(value) < zone {
            return Ok((value % upper) as usize);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_password_obeys_length_and_selected_classes() {
        let password = generate_password(PasswordPolicy {
            length: 48,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        })
        .expect("generate");
        assert_eq!(password.len(), 48);
        assert!(password.bytes().any(|b| LOWERCASE.contains(&b)));
        assert!(password.bytes().any(|b| UPPERCASE.contains(&b)));
        assert!(password.bytes().any(|b| DIGITS.contains(&b)));
        assert!(password.bytes().any(|b| SYMBOLS.contains(&b)));
    }

    #[test]
    fn rejection_sampling_discards_the_incomplete_modulo_tail() {
        let mut samples = [u32::MAX, 5].into_iter();
        let value = random_below_with(3, |bytes| {
            *bytes = samples.next().expect("test sample").to_le_bytes();
            Ok(())
        })
        .expect("unbiased sample");
        assert_eq!(value, 2);
    }

    #[test]
    fn guarantees_each_selected_class_at_minimum_supported_length() {
        let password = generate_password(PasswordPolicy {
            length: 8,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        })
        .expect("generate");
        assert_eq!(password.len(), 8);
        assert!(password.bytes().any(|b| LOWERCASE.contains(&b)));
        assert!(password.bytes().any(|b| UPPERCASE.contains(&b)));
        assert!(password.bytes().any(|b| DIGITS.contains(&b)));
        assert!(password.bytes().any(|b| SYMBOLS.contains(&b)));
    }

    #[test]
    fn excludes_ambiguous_characters_from_every_selected_class() {
        let password = generate_password(PasswordPolicy {
            length: 128,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        })
        .expect("generate");
        assert!(password.bytes().all(|byte| !AMBIGUOUS.contains(&byte)));
        assert!(password.bytes().any(|b| LOWERCASE.contains(&b)));
        assert!(password.bytes().any(|b| UPPERCASE.contains(&b)));
        assert!(password.bytes().any(|b| DIGITS.contains(&b)));
        assert!(password.bytes().any(|b| SYMBOLS.contains(&b)));
    }

    #[test]
    fn rejects_empty_character_policy() {
        let result = generate_password(PasswordPolicy {
            length: 20,
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
        });
        assert_eq!(
            result.unwrap_err(),
            PasswordGeneratorError::NoCharacterClasses
        );
    }

    #[test]
    fn rejects_out_of_range_length() {
        let result = generate_password(PasswordPolicy {
            length: 7,
            lowercase: true,
            uppercase: false,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
        });
        assert_eq!(result.unwrap_err(), PasswordGeneratorError::InvalidLength);
    }
}
