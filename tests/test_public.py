"""Public smoke tests for recovery phrase handling."""

from __future__ import annotations

import hashlib
import unicodedata

import pytest

from mnemonic import (
    check_wordlist,
    derive_seed,
    entropy_from_words,
    mnemonic_from_entropy,
    normalize_text,
    restore,
    seed_fingerprint,
    split_words,
    validate_words,
)

def list_word(index):
    return "w" + chr(97 + index % 26) + chr(97 + (index // 26) % 26) + chr(
        97 + (index // 676) % 26
    ) + "x"


WORDLIST = [list_word(index) for index in range(2048)]


def words_for(entropy):
    bits = "".join(format(byte, "08b") for byte in entropy)
    size = len(entropy) * 8 // 32
    bits += "".join(format(byte, "08b") for byte in hashlib.sha256(entropy).digest())[:size]
    return " ".join(
        WORDLIST[int(bits[index:index + 11], 2)] for index in range(0, len(bits), 11)
    )


def seed_for(phrase, passphrase=""):
    sentence = unicodedata.normalize("NFKD", phrase)
    salt = "mnemonic" + unicodedata.normalize("NFKD", passphrase)
    return hashlib.pbkdf2_hmac("sha512", sentence.encode(), salt.encode(), 2048, 64)


def test_text_is_folded_to_kompatibility_decomposition():
    assert normalize_text("caf\u00e9") == "cafe\u0301"
    assert normalize_text("cafe\u0301") == "cafe\u0301"
    assert normalize_text("plain") == "plain"
    with pytest.raises(ValueError):
        normalize_text("bell\x07")
    with pytest.raises(ValueError):
        normalize_text(None)


def test_splitting_is_one_ascii_space_only():
    phrase = words_for(bytes(range(16)))
    assert len(split_words(phrase)) == 12
    with pytest.raises(ValueError):
        split_words(phrase.replace(" ", "\t", 1))
    with pytest.raises(ValueError):
        split_words(" " + phrase)
    with pytest.raises(ValueError):
        split_words(phrase.replace(" ", "  ", 1))
    with pytest.raises(ValueError):
        split_words(phrase.replace(WORDLIST[0], WORDLIST[0].upper(), 1))
    with pytest.raises(ValueError):
        split_words(WORDLIST[0])


def test_wordlist_contract_and_entropy_round_trip():
    assert check_wordlist(WORDLIST) == WORDLIST
    with pytest.raises(ValueError):
        check_wordlist(WORDLIST[:2047])
    with pytest.raises(ValueError):
        check_wordlist([WORDLIST[0]] * 2048)
    entropy = bytes(range(16))
    phrase = mnemonic_from_entropy(entropy, WORDLIST)
    assert phrase == words_for(entropy)
    words = split_words(phrase)
    assert entropy_from_words(words, WORDLIST) == entropy
    assert validate_words(words, WORDLIST) == words
    with pytest.raises(ValueError):
        entropy_from_words(words, [WORDLIST[0]] * 2048)
    index = WORDLIST.index(words[-1])
    swapped = words[:-1] + [WORDLIST[(index + 1) % 2048]]
    with pytest.raises(ValueError):
        entropy_from_words(swapped, WORDLIST)
    assert entropy_from_words(split_words(words_for(bytes(range(20)))), WORDLIST) == bytes(range(20))


def test_seed_uses_the_salted_pbkdf2_profile():
    phrase = words_for(bytes(range(16)))
    assert derive_seed(phrase, "") == seed_for(phrase, "")
    assert derive_seed(phrase, "trezor") == seed_for(phrase, "trezor")
    assert derive_seed(phrase, "caf\u00e9") == seed_for(phrase, "cafe\u0301")
    assert derive_seed(phrase, "") != derive_seed(phrase, "trezor")
    assert len(derive_seed(phrase, "")) == 64


def test_restore_reports_entropy_seed_and_fingerprint():
    phrase = words_for(bytes(range(16)))
    result = restore(phrase, "", WORDLIST)
    assert result["ok"] is True
    assert result["entropy"] == bytes(range(16)).hex()
    assert result["seed"] == seed_for(phrase, "").hex()
    assert result["fingerprint"] == hashlib.sha256(seed_for(phrase, "")).hexdigest()[:16]
    assert seed_fingerprint(seed_for(phrase, "")) == result["fingerprint"]
    assert restore(WORDLIST[0] + " " + WORDLIST[1], "", WORDLIST)["reason"] == "words"
    assert restore(phrase.replace(WORDLIST[0], "zzzz", 1), "", WORDLIST)["reason"] == "wordlist"
    assert restore(phrase.replace(" ", "\t", 1), "", WORDLIST)["reason"] == "text"