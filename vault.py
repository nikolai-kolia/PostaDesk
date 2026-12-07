"""Per-user Windows Data Protection API. Plaintext never touches a temporary file."""
import ctypes
import os
import uuid
from ctypes import wintypes
from pathlib import Path


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def transform(content: bytes, decrypt: bool) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Требуется Windows с доступом к DPAPI.")
    memory = ctypes.create_string_buffer(content)
    source = Blob(len(content), ctypes.cast(memory, ctypes.POINTER(ctypes.c_ubyte)))
    result = Blob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    fn = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    fn.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                   ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    fn.restype = wintypes.BOOL
    try:
        # CRYPTPROTECT_UI_FORBIDDEN. Deliberately omit CRYPTPROTECT_LOCAL_MACHINE.
        if not fn(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
            raise RuntimeError("Windows не открыла защищённое хранилище этого пользователя.")
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.memset(memory, 0, len(memory))
        if result.data:
            ctypes.memset(result.data, 0, result.size)
            free = ctypes.windll.kernel32.LocalFree
            free.argtypes = [ctypes.c_void_p]
            free.restype = ctypes.c_void_p
            free(result.data)


class Vault:
    def __init__(self, path: Path):
        self.path = path
        path.mkdir(parents=True, exist_ok=True)

    def put(self, ref: str, secret: str):
        dest = self.path / ref
        tmp = self.path / uuid.uuid4().hex
        try:
            tmp.write_bytes(transform(secret.encode(), False))
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)

    def get(self, ref: str) -> str:
        return transform((self.path / ref).read_bytes(), True).decode()

    def exists(self, ref: str):
        return (self.path / ref).is_file()

