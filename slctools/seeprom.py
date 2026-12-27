"""SEEPROM (512 bytes, dumped by minute as seeprom.bin) parsing.

The production data that IOSU mirrors into /sys/config/sys_prod.xml is
stored in plain text at 0x140. The three 16-byte parameter blocks at 0x1C0
(hw_params, boot1_params, boot1_copy_params) are AES-128-ECB encrypted with
the SEEPROM key from the OTP; each ends in a CRC32 of its first 12 bytes,
which tells whether a dump is already decrypted (minute's
seeprom_decrypted.bin) and whether the key was right.
"""

import struct
import zlib
from Crypto.Cipher import AES

SEEPROM_SIZE = 0x200
OTP_SIZE = 0x400
OTP_SEEPROM_KEY = 0xA0

SYS_PROD = 0x140
PARAM_BLOCKS = {"hw_params": 0x1C0, "boot1_params": 0x1D0, "boot1_copy_params": 0x1E0}

def read_seeprom_key(otp_path):
    """The SEEPROM key, from the OTP at 0xA0."""
    with open(otp_path, "rb") as f:
        otp = f.read()
    if len(otp) != OTP_SIZE:
        raise ValueError(f"{otp_path} is not a 1024-byte otp.bin")
    return otp[OTP_SEEPROM_KEY:OTP_SEEPROM_KEY + 0x10]

def _block_ok(block):
    crc, = struct.unpack_from(">I", block, 12)
    return zlib.crc32(block[:12]) == crc

def _string(data, offset, size):
    return data[offset:offset + size].split(b"\0", 1)[0].decode("ascii")

def parse_sys_prod(data):
    """The sys_prod fields as named in sys_prod.xml (minus its own version).

    product_area and game_region are equal on every dump seen so far, so
    which of 0x140/0x148 is which isn't verified.
    """
    product_area, eeprom_version, game_region = struct.unpack_from(">IH2xI", data, SYS_PROD)
    revision, = struct.unpack_from(">H", data, SYS_PROD + 0x16)
    return {
        "product_area": product_area,
        "eeprom_version": eeprom_version,
        "game_region": game_region,
        "ntsc_pal": _string(data, SYS_PROD + 0x10, 4),
        "5ghz_country_code": _string(data, SYS_PROD + 0x14, 2),
        "5ghz_country_code_revision": revision,
        "code_id": _string(data, SYS_PROD + 0x18, 8),
        "serial_id": _string(data, SYS_PROD + 0x20, 16),
        "model_number": _string(data, SYS_PROD + 0x30, 16),
    }

def decrypt_params(data, seeprom_key=None):
    """Returns {name: 16-byte decrypted block}, or None if the dump is
    encrypted and no key was given. Raises ValueError on a CRC mismatch."""
    blocks = {name: data[off:off + 0x10] for name, off in PARAM_BLOCKS.items()}
    if all(_block_ok(b) for b in blocks.values()):
        return blocks
    if seeprom_key is None:
        return None
    blocks = {name: AES.new(seeprom_key, AES.MODE_ECB).decrypt(b) for name, b in blocks.items()}
    bad = [name for name, b in blocks.items() if not _block_ok(b)]
    if bad:
        raise ValueError(f"SEEPROM {', '.join(bad)} fail the CRC check after decryption (wrong OTP or corrupt dump?)")
    return blocks

def read_seeprom(path, otp_path=None):
    """Returns {"sys_prod": {...}, "boot1_versions": (primary, copy) or None}.

    sys_prod doesn't depend on the encrypted blocks, so failing to decrypt
    them only warns.
    """
    with open(path, "rb") as f:
        data = f.read()
    if len(data) != SEEPROM_SIZE:
        raise ValueError(f"{path} is not a 512-byte seeprom.bin")
    try:
        blocks = decrypt_params(data, read_seeprom_key(otp_path) if otp_path else None)
    except ValueError as e:
        print(f"Warning: {e}")
        blocks = None
    boot1_versions = None
    if blocks is not None:
        boot1_versions = tuple(struct.unpack_from(">H", blocks[name])[0]
                               for name in ("boot1_params", "boot1_copy_params"))
    return {"sys_prod": parse_sys_prod(data), "boot1_versions": boot1_versions}
