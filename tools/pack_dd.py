import struct

def pack_dd(cmd, flags=0, timeout=5, bdir="", odir="", pairs=None, sbuild="", ubr=0):
    pairs = pairs or []
    buf = b""
    def ai(v): nonlocal buf; buf += struct.pack('<i', int(v))
    def as_(s):
        nonlocal buf
        b = str(s or "").encode('utf-8') + b'\x00'
        buf += struct.pack('<L', len(b)) + b
    ai(cmd); ai(flags); ai(timeout)
    as_(bdir); as_(odir)
    ai(len(pairs)); as_(sbuild); ai(ubr)
    for s, d in pairs:
        as_(s); as_(d)
    return struct.pack('<L', len(buf)) + buf
