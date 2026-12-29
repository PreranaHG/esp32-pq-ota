
import sys

b = bytes.fromhex("".join(sys.argv[1].split()))

assert len(b) == 65 and b[0] == 4, "expected 65-byte uncompressed P-256 key"

body = ",".join("0x%02x" % x for x in b)

with open(r"..\main\vendor_ecdsa_pk.h", "w", newline="\n") as f:
    f.write("#pragma once\n#include <stdint.h>\n"
            "static const uint8_t VENDOR_ECDSA_PK[65] = {" + body + "};\n")

print("wrote ..\\main\\vendor_ecdsa_pk.h")
