import os
import sys
import hashlib
import grpc
import securedfs_pb2 as pb
import securedfs_pb2_grpc as rpc

GATEWAY_ADDR = os.getenv("GATEWAY_ADDR", "localhost:50051")
# UAS: lewat Ingress Traefik pakai GATEWAY_ADDR=127.0.0.1:443 dan GATEWAY_SNI=gateway.securedfs.local
# (nama SNI dipakai Traefik untuk memilih rute, dan dicocokkan dengan SAN sertifikat gateway)
GATEWAY_SNI = os.getenv("GATEWAY_SNI", "")
CERT_DIR = os.getenv("CERT_DIR", "../certs")
DOWNLOAD_DIR = "downloads"
LABELS = {"1": pb.PUBLIC, "2": pb.CONFIDENTIAL, "3": pb.SECRET}


def load(name):
    with open(os.path.join(CERT_DIR, name), "rb") as f:
        return f.read()


def sha256_of(data):
    return hashlib.sha256(data).hexdigest()


def connect(user):
    credentials = grpc.ssl_channel_credentials(
        root_certificates=load("ca.crt"),
        private_key=load(f"{user}.key"),
        certificate_chain=load(f"{user}.crt"),
    )
    options = [("grpc.ssl_target_name_override", GATEWAY_SNI)] if GATEWAY_SNI else []
    channel = grpc.secure_channel(GATEWAY_ADDR, credentials, options=options)
    grpc.channel_ready_future(channel).result(timeout=5)
    return rpc.GatewayStub(channel)


def upload(stub):
    path = input("Path file lokal: ").strip().strip('"')
    if not os.path.isfile(path):
        print("GAGAL: file tidak ditemukan di komputer ini")
        return
    choice = input("Label (1=PUBLIC, 2=CONFIDENTIAL, 3=SECRET): ").strip()
    if choice not in LABELS:
        print("GAGAL: pilihan label tidak valid")
        return

    with open(path, "rb") as f:
        data = f.read()
    request = pb.UploadRequest(filename=os.path.basename(path), content=data,
                               label=LABELS[choice], sha256=sha256_of(data))
    reply = stub.Upload(request)
    if reply.success:
        print(f"BERHASIL: {reply.message}")
        print(f"SHA-256: {request.sha256}")
    else:
        print(f"GAGAL: {reply.message}")


def download(stub, user):
    filename = input("Nama file: ").strip()
    reply = stub.Download(pb.FileRequest(filename=filename))
    if not reply.success:
        print(f"GAGAL: {reply.message}")
        return

    actual = sha256_of(reply.content)
    if actual != reply.info.sha256:
        print("INTEGRITY ERROR: hash file yang diterima beda dengan hash asli, file tidak disimpan")
        return

    folder = os.path.join(DOWNLOAD_DIR, user)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, os.path.basename(reply.info.filename))
    with open(path, "wb") as f:
        f.write(reply.content)
    print(f"BERHASIL: disimpan ke {path}")
    print(f"Label: {pb.Label.Name(reply.info.label)} | Owner: {reply.info.owner} | Dilayani: {reply.served_by}")
    print(f"SHA-256 cocok: {actual}")


def show_list(stub):
    files = stub.List(pb.ListRequest()).files
    if not files:
        print("(tidak ada file yang boleh kamu lihat)")
        return
    print(f"{'Nama file':<22}{'Label':<14}{'Owner':<10}{'Ukuran':>7}  SHA-256")
    for f in files:
        print(f"{f.filename:<22}{pb.Label.Name(f.label):<14}{f.owner:<10}{f.size:>7}  {f.sha256[:16]}...")


def delete(stub):
    filename = input("Nama file yang dihapus: ").strip()
    if input(f"Yakin hapus '{filename}'? (y/n): ").strip().lower() != "y":
        print("Dibatalkan")
        return
    reply = stub.Delete(pb.FileRequest(filename=filename))
    print(f"{'BERHASIL' if reply.success else 'GAGAL'}: {reply.message}")


def main():
    user = sys.argv[1] if len(sys.argv) > 1 else input("Login sebagai (alice/bob/charlie): ").strip()
    if not os.path.isfile(os.path.join(CERT_DIR, f"{user}.crt")):
        print(f"Sertifikat untuk '{user}' tidak ditemukan di {CERT_DIR}")
        return

    try:
        stub = connect(user)
    except grpc.FutureTimeoutError:
        print(f"Koneksi ke gateway {GATEWAY_ADDR} gagal: sertifikat ditolak atau gateway tidak aktif")
        return
    print(f"Terhubung ke gateway {GATEWAY_ADDR} sebagai {user} (mTLS)")

    while True:
        print("\n=== Secure Distributed File Storage ===")
        print("1. Upload file")
        print("2. Download file")
        print("3. Lihat daftar file")
        print("4. Hapus file")
        print("5. Keluar")
        choice = input("Pilih menu: ").strip()

        try:
            if choice == "1":
                upload(stub)
            elif choice == "2":
                download(stub, user)
            elif choice == "3":
                show_list(stub)
            elif choice == "4":
                delete(stub)
            elif choice == "5":
                print("Sampai jumpa!")
                break
            else:
                print("Menu tidak valid")
        except grpc.RpcError as e:
            print(f"ERROR: {e.code().name} - {e.details()}")


if __name__ == "__main__":
    main()