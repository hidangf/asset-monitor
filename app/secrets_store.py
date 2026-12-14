"""Encrypt credentials with Windows DPAPI for the current Windows user."""

import ctypes, sys
from ctypes import wintypes


class Blob(ctypes.Structure):
    _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]


def transform(value, encrypt):
    if sys.platform != 'win32':
        raise RuntimeError('Хранение паролей доступно только в Windows')
    raw = value.encode('utf-8') if encrypt else value
    buffer = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    source = Blob(len(raw), buffer)
    target = Blob()
    crypt = ctypes.windll.crypt32
    if encrypt:
        ok = crypt.CryptProtectData(
            ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)
        )
    else:
        ok = crypt.CryptUnprotectData(
            ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)
        )
    if not ok:
        raise OSError('Не удалось обработать учётные данные Windows')
    try:
        result = ctypes.string_at(target.data, target.size)
    finally:
        ctypes.windll.kernel32.LocalFree(target.data)
    return result if encrypt else result.decode('utf-8')


def encrypt(value):
    return transform(value, True)


def decrypt(value):
    return transform(value, False)
