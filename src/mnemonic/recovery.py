"""Recovery phrase handling for a hardware wallet seed.

A phrase is a sequence of lower case ASCII words drawn from a caller supplied
list of two thousand and forty eight entries.  Every eleven bits of the phrase
index one word, and the last bits of the phrase carry the checksum taken from
the head of the SHA-256 digest of the entropy.  The seed itself is the PBKDF2
result over the normalised phrase and the normalised passphrase; the salt is
the literal prefix joined to the passphrase.  Everything is compared and stored
in normalisation form KD (compatibility decomposition).
"""

from __future__ import annotations

import hashlib
import unicodedata

WORDLIST_SIZE = 2048
WORD_BITS = 11
VALID_LENGTHS = (12, 15, 18, 21, 24)
ENTROPY_BITS = (128, 160, 192, 224, 256)
ITERATIONS = 2048
SEED_BYTES = 64
SALT_PREFIX = "mnemonic"

# The only characters a phrase may hold: lower case ASCII letters and the
# single ASCII space that separates them.
_ALPHABET = frozenset("abcdefghijklmnopqrstuvwxyz ")


def _bad(reason):
    """The one rejection shape every failing stage returns."""
    return {"ok": False, "reason": reason, "entropy": None, "seed": None,
            "fingerprint": None}


def _kd(text):
    """Fold one string into normalisation form KD."""
    return unicodedata.normalize("NFKD", text)


def normalize_text(text):
    """Fold one string into normalisation form KD, rejecting controls."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    folded = _kd(text)
    for character in folded:
        if unicodedata.category(character) == "Cc":
            raise ValueError("text carries a control character")
    return folded


def split_words(phrase):
    """Split a phrase on single ASCII spaces only."""
    if not isinstance(phrase, str) or not phrase:
        raise ValueError("phrase must be a non-empty string")
    if phrase[0] == " " or phrase[-1] == " ":
        raise ValueError("phrase must not carry outer spaces")
    for character in phrase:
        if character not in _ALPHABET:
            raise ValueError("phrase carries a character outside the alphabet")
    words = phrase.split(" ")
    if any(not word for word in words):
        raise ValueError("phrase carries an empty word")
    if len(words) not in VALID_LENGTHS:
        raise ValueError("phrase has an unsupported word count")
    return words


def check_wordlist(wordlist):
    """A wordlist must be two thousand and forty eight distinct entries.

    Entries are compared and returned in normalisation form KD, so two entries
    that differ only by a compatibility composition count as duplicates.
    """
    if not isinstance(wordlist, (list, tuple)):
        raise ValueError("wordlist must be a sequence")
    if len(wordlist) != WORDLIST_SIZE:
        raise ValueError("wordlist must hold 2048 entries")
    folded = []
    seen = set()
    for word in wordlist:
        if not isinstance(word, str) or not word:
            raise ValueError("wordlist entries must be non-empty strings")
        entry = _kd(word)
        if entry in seen:
            raise ValueError("wordlist entries must be distinct")
        seen.add(entry)
        folded.append(entry)
    return folded


def validate_words(words, wordlist):
    """Every word must be present in the list."""
    if not isinstance(words, (list, tuple)) or not words:
        raise ValueError("words must be a non-empty sequence")
    allowed = set(check_wordlist(wordlist))
    for word in words:
        if not isinstance(word, str):
            raise ValueError("words must be strings")
        if _kd(word) not in allowed:
            raise ValueError("word is not in the wordlist")
    return list(words)


def _checksum_bits(total_bits):
    """Checksum width: the total bit count divided by thirty three."""
    return total_bits // 33


def entropy_from_words(words, wordlist):
    """Recover the entropy and verify the checksum."""
    validate_words(words, wordlist)
    folded_list = check_wordlist(wordlist)
    lookup = {word: index for index, word in enumerate(folded_list)}
    bits = "".join(format(lookup[_kd(word)], "011b") for word in words)
    total = len(words) * WORD_BITS
    checksum_bits = _checksum_bits(total)
    entropy_bits = total - checksum_bits
    if entropy_bits not in ENTROPY_BITS:
        raise ValueError("phrase length does not map to a supported size")
    entropy_length = entropy_bits // 8
    payload = bits[:entropy_bits]
    entropy = int(payload, 2).to_bytes(entropy_length, "big")
    digest_bits = "".join(format(byte, "08b") for byte in hashlib.sha256(entropy).digest())
    if bits[entropy_bits:] != digest_bits[:checksum_bits]:
        raise ValueError("checksum does not match")
    return entropy


def mnemonic_from_entropy(entropy, wordlist):
    """Encode entropy as a phrase, patching the checksum on the same rule."""
    if not isinstance(entropy, (bytes, bytearray)):
        raise ValueError("entropy must be bytes")
    folded_list = check_wordlist(wordlist)
    if len(entropy) * 8 not in ENTROPY_BITS:
        raise ValueError("entropy has an unsupported size")
    checksum_bits = len(entropy) * 8 // 32
    bits = "".join(format(byte, "08b") for byte in entropy)
    digest_bits = "".join(format(byte, "08b") for byte in hashlib.sha256(bytes(entropy)).digest())
    bits += digest_bits[:checksum_bits]
    return " ".join(
        folded_list[int(bits[index:index + WORD_BITS], 2)]
        for index in range(0, len(bits), WORD_BITS)
    )


def derive_seed(phrase, passphrase=""):
    """PBKDF2-HMAC-SHA512 over the normalised phrase and salted passphrase."""
    if not isinstance(phrase, str) or not phrase:
        raise ValueError("phrase must be a non-empty string")
    if not isinstance(passphrase, str):
        raise ValueError("passphrase must be a string")
    sentence = normalize_text(phrase)
    salt = SALT_PREFIX + normalize_text(passphrase)
    return hashlib.pbkdf2_hmac(
        "sha512", sentence.encode("utf-8"), salt.encode("utf-8"), ITERATIONS, SEED_BYTES
    )


def seed_fingerprint(seed):
    """Report a short identifier for one seed."""
    if not isinstance(seed, (bytes, bytearray)) or not seed:
        raise ValueError("seed must be non-empty bytes")
    return hashlib.sha256(bytes(seed)).hexdigest()[:16]


def restore(phrase, passphrase, wordlist):
    """Run the recovery pipeline and report the first failing stage.

    Stages run strictly in order: normalisation, splitting, wordlist,
    checksum, derivation, fingerprint.  A failing stage stops the pipeline and
    every rejection shares the same shape with the three payload fields empty.
    """
    try:
        normalize_text(phrase)
        normalize_text(passphrase)
    except ValueError:
        return _bad("text")
    try:
        # Splitting inspects the raw phrase: compatibility folding would turn a
        # non-breaking space or a full-width letter into an acceptable one, so
        # the already-validated raw text is what the delimiter rules are applied
        # to.  Accepted words are pure lower case ASCII, hence already in KD.
        words = split_words(phrase)
    except ValueError:
        return _bad("words")
    try:
        validate_words(words, wordlist)
    except ValueError:
        return _bad("wordlist")
    try:
        entropy = entropy_from_words(words, wordlist)
    except ValueError:
        return _bad("checksum")
    sentence = " ".join(words)
    seed = derive_seed(sentence, passphrase)
    return {
        "ok": True,
        "reason": None,
        "entropy": entropy.hex(),
        "seed": seed.hex(),
        "fingerprint": seed_fingerprint(seed),
    }
