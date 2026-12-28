"""为公开样本构造带 RFC 3161 文档戳或签名值戳的最小 PDF，仅从 generate-timestamps.sh 调用。"""
from pathlib import Path
import subprocess
import sys


def openssl(*args):
    subprocess.run(["openssl", *args], check=True)


def token(data):
    Path("bound.bin").write_bytes(data)
    openssl("ts", "-query", "-data", "bound.bin", "-sha256", "-cert", "-out", "bound.tsq")
    openssl("ts", "-reply", "-config", "tsa.cnf", "-queryfile", "bound.tsq", "-out", "bound.tsr")
    openssl("ts", "-verify", "-in", "bound.tsr", "-data", "bound.bin", "-CAfile", "ca.pem")
    openssl("ts", "-reply", "-in", "bound.tsr", "-token_out", "-out", "bound.tst")
    return Path("bound.tst").read_bytes()


def der(tag, data):
    length = len(data)
    n = (length.bit_length() + 7) // 8
    prefix = bytes([length]) if length < 128 else bytes([128 + n]) + length.to_bytes(n, "big")
    return bytes([tag]) + prefix + data


def split(data):
    offset = 0
    while offset < len(data):
        start = offset
        length = data[offset + 1]
        offset += 2
        if length > 127:
            n = length - 128
            length = int.from_bytes(data[offset:offset+n], "big")
            offset += n
        yield data[start:offset+length], data[offset:offset+length]
        offset += length


def sign_and_stamp(data):
    # 仅附加未签名属性，原始签名及签名属性保持逐字节一致。
    Path("covered.bin").write_bytes(data)
    openssl("cms", "-sign", "-binary", "-md", "sha256", "-signer", "document.pem",
            "-inkey", "document.key", "-in", "covered.bin", "-outform", "DER", "-out", "signature")
    _, wrapper = next(split(Path("signature").read_bytes()))
    oid, context = split(wrapper)
    _, signed = next(split(context[1]))
    fields = list(split(signed))
    _, signer = next(split(fields[-1][1]))
    signature = list(split(signer))[-1][1]
    attribute = der(48, bytes.fromhex("060b2a864886f70d010910020e") + der(49, token(signature)))
    updated = b"".join(raw for raw, _ in fields[:-1]) + der(49, der(48, signer + der(161, attribute)))
    encoded = der(48, oid[0] + der(160, der(48, updated)))
    Path("signature").write_bytes(encoded)
    openssl("cms", "-verify", "-binary", "-inform", "DER", "-in", "signature", "-content", "covered.bin",
            "-CAfile", "document.pem", "-out", "validated.bin")
    return encoded


def create_pdf(document):
    subtype = b"/DocTimeStamp /SubFilter /ETSI.RFC3161" if document else b"/Sig /SubFilter /adbe.pkcs7.detached"
    placeholder = b"0" * 12288
    values = b"0 0000000000 0000000000 0000000000"
    pdf = bytearray(b"%PDF-1.7\n")
    offsets = []
    for i, obj in enumerate([
        b"/Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >>",
        b"/Type /Pages /Kids [3 0 R] /Count 1",
        b"/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [4 0 R] /Resources << >>",
        b"/Type /Annot /Subtype /Widget /FT /Sig /Rect [0 0 0 0] /T (Demo) /V 5 0 R /P 3 0 R",
        b"/Type " + subtype + b" /ByteRange [" + values + b"] /Contents <" + placeholder + b">",
    ], start=1):
        offsets.append(len(pdf))
        pdf += b"%d 0 obj\n<< " % i + obj + b" >>\nendobj\n"
    xref = len(pdf)
    pdf += b"xref\n0 6\n0000000000 65535 f \n"
    for offset in offsets:
        pdf += b"%010d 00000 n \n" % offset
    pdf += b"trailer\n<< /Root 1 0 R /Size 6 >>\nstartxref\n%d\n%%%%EOF\n" % xref
    a = pdf.index(placeholder) - 1
    b = a + len(placeholder) + 2
    pdf = pdf.replace(values, b"0 %010d %010d %010d" % (a, b, len(pdf)-b))
    signed = pdf[:a] + pdf[b:]
    content = (token(signed) if document else sign_and_stamp(signed)).hex().encode()
    assert len(content) <= len(placeholder)
    pdf[a+1:a+1+len(content)] = content
    return pdf


if __name__ == "__main__":
    out = Path(sys.argv[1])
    openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Demo PDF Signer",
            "-keyout", "document.key", "-out", "document.pem", "-days", "365", "-sha256")
    (out / "document.pdf").write_bytes(create_pdf(True))
    (out / "signature.pdf").write_bytes(create_pdf(False))
