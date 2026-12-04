import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def encrypt_aes(key, plaintext, mode, iv=None):
    if mode == AES.MODE_CBC:
        cipher = AES.new(key, mode, iv) if iv else AES.new(key, mode)
        used_iv = cipher.iv
    else:
        cipher = AES.new(key, mode)
        used_iv = None

    ciphertext = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
    return ciphertext, used_iv


def decrypt_aes(key, ciphertext, mode, iv=None):
    if mode == AES.MODE_CBC:
        cipher = AES.new(key, mode, iv)
    else:
        cipher = AES.new(key, mode)

    return unpad(cipher.decrypt(ciphertext), AES.block_size)


def main():
    key = get_random_bytes(16)
    plaintext = "ThisTextRepeats.ThisTextRepeats.ButThisPartIsNot"
    plaintext_bytes = plaintext.encode()
    original_hash = sha256(plaintext_bytes)

    print("Plaintext & Original Hash")
    print("Plaintext:", plaintext)
    print("Key (hex):", key.hex())
    print("SHA-256 (hex):", original_hash)

    ecb_ct, _ = encrypt_aes(key, plaintext, AES.MODE_ECB)
    ecb_dec = decrypt_aes(key, ecb_ct, AES.MODE_ECB)
    ecb_hash = sha256(ecb_dec)

    print("\nECB Mode")
    print("Ciphertext (hex):", ecb_ct.hex())
    print("Decrypted:", ecb_dec.decode())
    print("Text Match:", ecb_dec == plaintext_bytes)
    print("Hash (hex):", ecb_hash)
    print("Hash Match:", ecb_hash == original_hash)

    cbc_ct, iv = encrypt_aes(key, plaintext, AES.MODE_CBC)
    cbc_dec = decrypt_aes(key, cbc_ct, AES.MODE_CBC, iv)
    cbc_hash = sha256(cbc_dec)

    print("\nCBC Mode")
    print("IV (hex):", iv.hex())
    print("Ciphertext (hex):", cbc_ct.hex())
    print("Decrypted:", cbc_dec.decode())
    print("Text Match:", cbc_dec == plaintext_bytes)
    print("Hash (hex):", cbc_hash)
    print("Hash Match:", cbc_hash == original_hash)

    new_iv = get_random_bytes(16)
    cbc_ct_2, _ = encrypt_aes(key, plaintext, AES.MODE_CBC, new_iv)

    print("\n(a): Changing IV in CBC")
    print("Original IV:", iv.hex())
    print("New IV:", new_iv.hex())
    print("Original CT:", cbc_ct.hex())
    print("New CT:", cbc_ct_2.hex())
    print("Same Ciphertext?:", cbc_ct == cbc_ct_2)

    print("\n(b): Identical Blocks in ECB")
    print("Plaintext Block 1:", plaintext[0:16])
    print("Plaintext Block 2:", plaintext[16:32])
    print("ECB Block 1 (hex):", ecb_ct[0:16].hex())
    print("ECB Block 2 (hex):", ecb_ct[16:32].hex())
    print("ECB Blocks Equal?:", ecb_ct[0:16] == ecb_ct[16:32])

    flipped_iv = bytearray(iv)
    flipped_iv[0] ^= 1

    bad_dec = decrypt_aes(key, cbc_ct, AES.MODE_CBC, bytes(flipped_iv))
    bad_hash = sha256(bad_dec)
    diff_bits = (int(original_hash, 16) ^ int(bad_hash, 16)).bit_count()

    print("\n(c): Flipping 1 Bit of IV in CBC")
    print("Original IV:", iv.hex())
    print("Flipped IV:", flipped_iv.hex())
    print("Original Text:", plaintext)
    print("Decrypted Text:", bad_dec.decode())
    print("Original Hash:", original_hash)
    print("New Hash:", bad_hash)
    print("Differing Bits:", f"{diff_bits} / 256")


if __name__ == "__main__":
    main()
