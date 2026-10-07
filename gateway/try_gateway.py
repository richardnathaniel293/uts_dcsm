import os
import sys
import hashlib
import grpc
import securedfs_pb2 as pb
import securedfs_pb2_grpc as rpc

CERT_DIR = "../certs"
FILES = ["gaji.txt", "laporan.txt", "pengumuman.txt"]


def load(name):
    with open(os.path.join(CERT_DIR, name), "rb") as f:
        return f.read()


def connect(user):
    if user == "tanpa-cert":
        credentials = grpc.ssl_channel_credentials(root_certificates=load("ca.crt"))
    else:
        credentials = grpc.ssl_channel_credentials(
            root_certificates=load("ca.crt"),
            private_key=load(f"{user}.key"),
            certificate_chain=load(f"{user}.crt"),
        )
    return rpc.GatewayStub(grpc.secure_channel("localhost:50051", credentials))


def upload(stub, filename, data, label):
    request = pb.UploadRequest(filename=filename, content=data, label=label,
                               sha256=hashlib.sha256(data).hexdigest())
    reply = stub.Upload(request)
    status = "OK   " if reply.success else "GAGAL"
    print(f"  Upload {filename} [{pb.Label.Name(label)}]: {status} - {reply.message}")


def download(stub, filename):
    reply = stub.Download(pb.FileRequest(filename=filename))
    if reply.success:
        print(f"  Download {filename}: OK    - {reply.content} (dari {reply.served_by})")
    else:
        print(f"  Download {filename}: GAGAL - {reply.message}")


def show_list(stub):
    files = stub.List(pb.ListRequest()).files
    print("  List:", [(f.filename, pb.Label.Name(f.label), f.owner) for f in files])


def delete(stub, filename):
    reply = stub.Delete(pb.FileRequest(filename=filename))
    status = "OK   " if reply.success else "GAGAL"
    print(f"  Delete {filename}: {status} - {reply.message}")


def setup():
    print("=== setup: tiap user upload 1 file sesuai clearance-nya ===")
    upload(connect("alice"), "gaji.txt", b"gaji direksi 100 juta", pb.SECRET)
    upload(connect("bob"), "laporan.txt", b"laporan keuangan Q3", pb.CONFIDENTIAL)
    upload(connect("charlie"), "pengumuman.txt", b"besok libur", pb.PUBLIC)


def baca(stub):
    show_list(stub)
    for filename in FILES:
        download(stub, filename)


def tulis(stub, user):
    upload(stub, f"tes-{user}-public.txt", b"tes", pb.PUBLIC)
    upload(stub, f"tes-{user}-confidential.txt", b"tes", pb.CONFIDENTIAL)
    upload(stub, f"tes-{user}-secret.txt", b"tes", pb.SECRET)
    upload(stub, "gaji.txt", b"gaji direksi 100 juta", pb.SECRET)
    delete(stub, f"tes-{user}-secret.txt")


def run():
    mode = sys.argv[1] if len(sys.argv) > 1 else "setup"
    user = sys.argv[2] if len(sys.argv) > 2 else "alice"

    try:
        if mode == "setup":
            setup()
            return
        stub = connect(user)
        print(f"=== {user} ({mode}) ===")
        if mode == "baca":
            baca(stub)
        elif mode == "tulis":
            tulis(stub, user)
    except grpc.RpcError as e:
        print("  DITOLAK:", e.code().name, "-", e.details())


if __name__ == "__main__":
    run()