#!/usr/bin/env python3
import ctypes
import ctypes.util
import sys

PAM_SUCCESS = 0
PAM_PROMPT_ECHO_OFF = 1
PAM_RHOST = 4
PAM_TTY = 5
PAM_CONV = 7
PAM_USER = 2

libpam_path = ctypes.util.find_library("pam")
if not libpam_path:
    print("pam library not found", file=sys.stderr)
    sys.exit(2)

libpam = ctypes.CDLL(libpam_path)

class PamMessage(ctypes.Structure):
    _fields_ = [("msg_style", ctypes.c_int), ("msg", ctypes.c_char_p)]

class PamResponse(ctypes.Structure):
    _fields_ = [("resp", ctypes.c_char_p), ("resp_retcode", ctypes.c_int)]

class PamConv(ctypes.Structure):
    pass

CONV_FUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.POINTER(PamMessage)),
    ctypes.POINTER(ctypes.POINTER(PamResponse)),
    ctypes.c_void_p,
)

PamConv._fields_ = [("conv", CONV_FUNC), ("appdata_ptr", ctypes.c_void_p)]

libpam.pam_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(PamConv), ctypes.POINTER(ctypes.c_void_p)]
libpam.pam_start.restype = ctypes.c_int
libpam.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
libpam.pam_authenticate.restype = ctypes.c_int
libpam.pam_acct_mgmt.argtypes = [ctypes.c_void_p, ctypes.c_int]
libpam.pam_acct_mgmt.restype = ctypes.c_int
libpam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
libpam.pam_end.restype = ctypes.c_int

libc_path = ctypes.util.find_library("c")
if not libc_path:
    print("c library not found", file=sys.stderr)
    sys.exit(2)

libc = ctypes.CDLL(libc_path)
libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
libc.calloc.restype = ctypes.c_void_p
libc.malloc.argtypes = [ctypes.c_size_t]
libc.malloc.restype = ctypes.c_void_p
libc.memcpy.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
libc.memcpy.restype = ctypes.c_void_p


def main():
    if len(sys.argv) != 2:
        return 2

    username = sys.argv[1].encode("utf-8")
    password = sys.stdin.buffer.read().decode("utf-8", errors="ignore").rstrip("\n")
    password_bytes = password.encode("utf-8")
    
    # Debug: log to stderr
    debug = True
    if debug:
        print(f"DEBUG: username={sys.argv[1]}, password_len={len(password)}", file=sys.stderr)

    @CONV_FUNC
    def conversation(num_msg, msg, resp, appdata_ptr):
        array_type = ctypes.POINTER(PamMessage) * num_msg
        messages = ctypes.cast(msg, ctypes.POINTER(array_type)).contents
        responses = ctypes.cast(
            libc.calloc(num_msg, ctypes.sizeof(PamResponse)),
            ctypes.POINTER(PamResponse),
        )

        if not responses:
            return 1

        for index in range(num_msg):
            if messages[index].contents.msg_style == PAM_PROMPT_ECHO_OFF:
                # Allocate memory with libc.malloc and copy password bytes
                pwd_len = len(password_bytes)
                pwd_ptr = libc.malloc(pwd_len + 1)
                if pwd_ptr:
                    ctypes.memmove(pwd_ptr, password_bytes, pwd_len)
                    ctypes.cast(pwd_ptr, ctypes.POINTER(ctypes.c_char))[pwd_len] = 0  # Null terminate
                    responses[index].resp = ctypes.cast(pwd_ptr, ctypes.c_char_p)
                else:
                    return 1
            else:
                responses[index].resp = None
            responses[index].resp_retcode = 0

        resp[0] = responses
        return PAM_SUCCESS

    conv = PamConv(conversation, None)
    pam_handle = ctypes.c_void_p()

    result = libpam.pam_start(b"login", username, ctypes.byref(conv), ctypes.byref(pam_handle))
    if debug:
        print(f"DEBUG: pam_start result={result}", file=sys.stderr)
    if result != PAM_SUCCESS:
        return 1

    try:
        result = libpam.pam_authenticate(pam_handle, 0)
        if debug:
            print(f"DEBUG: pam_authenticate result={result}", file=sys.stderr)
        if result != PAM_SUCCESS:
            return 1

        result = libpam.pam_acct_mgmt(pam_handle, 0)
        if debug:
            print(f"DEBUG: pam_acct_mgmt result={result}", file=sys.stderr)
        if result != PAM_SUCCESS:
            return 1

        return 0
    finally:
        libpam.pam_end(pam_handle, result)


if __name__ == "__main__":
    sys.exit(main())
