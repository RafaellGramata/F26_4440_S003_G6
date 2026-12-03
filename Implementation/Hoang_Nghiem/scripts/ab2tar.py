import sys, zlib

src, dst = sys.argv[1], sys.argv[2]
data = open(src, "rb").read()

# Header: 4 line of text (ANDROID BACKUP / version / compression / encryption)
parts = data.split(b"\n", 4)
print("Header:", [p.decode(errors="replace") for p in parts[:4]])
if parts[3] != b"none":
    sys.exit("Backup is encrypted, cannot unpack without password")

body = parts[4]
d = zlib.decompressobj()
out = d.decompress(body) + d.flush()
open(dst, "wb").write(out)
print(f"Wrote {len(out):,} bytes to {dst}")