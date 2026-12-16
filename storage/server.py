import os
import sys
import json
import hashlib
import threading
from concurrent import futures
import grpc

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import securedfs_pb2
import securedfs_pb2_grpc

STORAGE_DIR = os.getenv("STORAGE_DIR", "./data_storage")
NODE_ROLE = os.getenv("NODE_ROLE", "PRIMARY")
BACKUP_NODE_ADDR = os.getenv("BACKUP_NODE_ADDR", "storage-backup:50062")

# B-01 (UAS): mTLS antar pod. Kalau TLS_DIR kosong, perilakunya sama dengan UTS (tanpa TLS).
TLS_DIR = os.getenv("TLS_DIR", "")
TLS_NAME = os.getenv("TLS_NAME", "")  # nama sertifikat node ini, mis. storage-primary
ALLOWED_CLIENTS = {c.strip() for c in os.getenv("ALLOWED_CLIENTS", "").split(",") if c.strip()}

# File dan metadata disimpan di folder terpisah (seperti manifest kuis W7),
# jadi metadata tidak bisa ditimpa lewat upload file
FILES_DIR = os.path.join(STORAGE_DIR, "files")
META_DIR = os.path.join(STORAGE_DIR, "meta")

REPLICATION_TIMEOUT = 5

# SECRET & CONFIDENTIAL direplikasi synchronous, PUBLIC asynchronous
SYNC_LABELS = (securedfs_pb2.SECRET, securedfs_pb2.CONFIDENTIAL)


def _load_tls(name):
    with open(os.path.join(TLS_DIR, name), "rb") as f:
        return f.read()


def _backup_channel():
    if not TLS_DIR:
        return grpc.insecure_channel(BACKUP_NODE_ADDR)
    credentials = grpc.ssl_channel_credentials(
        root_certificates=_load_tls("ca.crt"),
        private_key=_load_tls(f"{TLS_NAME}.key"),
        certificate_chain=_load_tls(f"{TLS_NAME}.crt"),
    )
    return grpc.secure_channel(BACKUP_NODE_ADDR, credentials)


class CallerAllowlist(grpc.ServerInterceptor):
    """Sertifikat dari CA lab saja tidak cukup: CN pemanggil juga harus ada di ALLOWED_CLIENTS."""

    def __init__(self, allowed):
        self.allowed = allowed

    def intercept_service(self, continuation, handler_call_details):
        handler = continuation(handler_call_details)
        if handler is None or handler.unary_unary is None:
            return handler
        method = handler_call_details.method.rsplit("/", 1)[-1]
        inner = handler.unary_unary

        def guarded(request, context):
            names = context.auth_context().get("x509_common_name", [])
            caller = names[0].decode() if names else "(tanpa CN)"
            if caller not in self.allowed:
                print(f"[{NODE_ROLE}] DITOLAK: pemanggil '{caller}' tidak diizinkan memanggil {method}")
                context.abort(grpc.StatusCode.PERMISSION_DENIED, f"pemanggil '{caller}' tidak diizinkan")
            return inner(request, context)

        return grpc.unary_unary_rpc_method_handler(
            guarded,
            request_deserializer=handler.request_deserializer,
            response_serializer=handler.response_serializer,
        )


class StorageService(securedfs_pb2_grpc.StorageNodeServicer):
    def __init__(self):
        os.makedirs(FILES_DIR, exist_ok=True)
        os.makedirs(META_DIR, exist_ok=True)

    def _sanitize_filename(self, filename):
        # Mencegah Path Traversal attack (STRIDE: Tampering)
        safe_filename = os.path.basename(filename)
        if safe_filename in ("", ".", "..") or safe_filename.startswith("."):
            return ""
        return safe_filename

    def _get_file_path(self, safe_filename):
        return os.path.join(FILES_DIR, safe_filename)

    def _get_meta_path(self, safe_filename):
        return os.path.join(META_DIR, f"{safe_filename}.meta.json")

    def _save_metadata(self, safe_filename, sha256, size, label, owner):
        # Menyimpan metadata label & owner (TC-02) serta hash original (TC-03)
        meta = {
            "filename": safe_filename,
            "sha256": sha256,
            "size": size,
            "label": label,
            "owner": owner
        }
        with open(self._get_meta_path(safe_filename), "w") as f:
            json.dump(meta, f)

    def _load_metadata(self, safe_filename):
        meta_path = self._get_meta_path(safe_filename)
        if os.path.exists(meta_path):
            with open(meta_path, "r") as f:
                return json.load(f)
        return None

    def _to_file_info(self, meta):
        return securedfs_pb2.FileInfo(
            filename=meta["filename"],
            sha256=meta["sha256"],
            size=meta.get("size", 0),
            label=meta["label"],
            owner=meta["owner"]
        )

    def _delete_local(self, safe_filename):
        for path in (self._get_file_path(safe_filename), self._get_meta_path(safe_filename)):
            if os.path.exists(path):
                os.remove(path)

    def _replicate_to_backup(self, request):
        with _backup_channel() as channel:
            stub = securedfs_pb2_grpc.StorageNodeStub(channel)
            return stub.Replicate(request, timeout=REPLICATION_TIMEOUT)

    def _replicate_async(self, request):
        try:
            rep_res = self._replicate_to_backup(request)
            print(f"[{NODE_ROLE}] [ASYNC] Hasil Replikasi: {rep_res.message}")
        except grpc.RpcError as e:
            print(f"[{NODE_ROLE}] WARNING: Replikasi async ke Backup gagal: {e.code().name}")

    def Put(self, request, context):
        safe_filename = self._sanitize_filename(request.info.filename)
        if not safe_filename:
            return securedfs_pb2.StatusReply(success=False, message="Nama file tidak valid")

        content = request.content
        sha256_hash = hashlib.sha256(content).hexdigest()

        # Integritas saat transit: hash dari client harus sama dengan hash isi file
        if sha256_hash != request.info.sha256:
            print(f"[{NODE_ROLE}] DITOLAK: SHA-256 '{safe_filename}' tidak cocok dengan hash dari client")
            return securedfs_pb2.StatusReply(success=False, message="SHA-256 tidak cocok, file rusak saat dikirim")

        try:
            with open(self._get_file_path(safe_filename), "wb") as f:
                f.write(content)
            self._save_metadata(safe_filename, sha256_hash, len(content), request.info.label, request.info.owner)
            print(f"[{NODE_ROLE}] File '{safe_filename}' tersimpan. SHA-256: {sha256_hash}")
        except OSError as e:
            return securedfs_pb2.StatusReply(success=False, message=f"Gagal simpan: {str(e)}")

        if NODE_ROLE != "PRIMARY":
            return securedfs_pb2.StatusReply(success=True, message=f"File tersimpan di {NODE_ROLE}")

        # Synchronous Replication: tunggu konfirmasi Backup sebelum membalas
        if request.info.label in SYNC_LABELS:
            try:
                rep_res = self._replicate_to_backup(request)
            except grpc.RpcError as e:
                rep_res = securedfs_pb2.StatusReply(success=False, message=e.code().name)

            if not rep_res.success:
                # Rollback: file sensitif tidak boleh hanya punya 1 salinan
                self._delete_local(safe_filename)
                print(f"[{NODE_ROLE}] Replikasi sync '{safe_filename}' gagal ({rep_res.message}), upload dibatalkan")
                return securedfs_pb2.StatusReply(
                    success=False,
                    message=f"Replikasi sync ke Backup gagal ({rep_res.message}), upload dibatalkan"
                )

            print(f"[{NODE_ROLE}] [SYNC] Hasil Replikasi: {rep_res.message}")
            return securedfs_pb2.StatusReply(success=True, message="File tersimpan di PRIMARY dan BACKUP (sync)")

        # Asynchronous Replication: langsung balas, replikasi jalan di background
        threading.Thread(target=self._replicate_async, args=(request,), daemon=True).start()
        return securedfs_pb2.StatusReply(success=True, message="File tersimpan di PRIMARY, replikasi ke BACKUP berjalan (async)")

    def Get(self, request, context):
        safe_filename = self._sanitize_filename(request.filename)
        filepath = self._get_file_path(safe_filename)

        if not safe_filename or not os.path.isfile(filepath):
            context.set_code(grpc.StatusCode.NOT_FOUND)
            context.set_details(f"File '{request.filename}' tidak ditemukan di {NODE_ROLE}.")
            return securedfs_pb2.DownloadReply()

        with open(filepath, "rb") as f:
            content = f.read()

        current_sha256 = hashlib.sha256(content).hexdigest()
        meta = self._load_metadata(safe_filename)

        # Metadata hilang = integritas tidak bisa dibuktikan, jadi ditolak (fail-closed)
        if meta is None:
            print(f"[{NODE_ROLE}] INTEGRITY ERROR: Metadata '{safe_filename}' hilang!")
            context.set_code(grpc.StatusCode.DATA_LOSS)
            context.set_details("Metadata file hilang, integritas tidak bisa diverifikasi!")
            return securedfs_pb2.DownloadReply()

        # Validasi integritas / Deteksi Tampering (TC-03)
        if meta["sha256"] != current_sha256:
            print(f"[{NODE_ROLE}] INTEGRITY ERROR: File '{safe_filename}' mengalami tampering!")
            context.set_code(grpc.StatusCode.DATA_LOSS)
            context.set_details("File terdeteksi mengalami kerusakan / modifikasi ilegal!")
            return securedfs_pb2.DownloadReply()

        return securedfs_pb2.DownloadReply(
            success=True,
            message="OK",
            content=content,
            info=self._to_file_info(meta),
            served_by=NODE_ROLE
        )

    def ListFiles(self, request, context):
        files_list = []
        for fname in sorted(os.listdir(FILES_DIR)):
            meta = self._load_metadata(fname)
            if meta is None:
                print(f"[{NODE_ROLE}] WARNING: '{fname}' tidak punya metadata, tidak ditampilkan")
                continue
            files_list.append(self._to_file_info(meta))

        return securedfs_pb2.ListReply(files=files_list)

    def Remove(self, request, context):
        safe_filename = self._sanitize_filename(request.filename)

        success = bool(safe_filename) and os.path.isfile(self._get_file_path(safe_filename))
        if success:
            self._delete_local(safe_filename)
            print(f"[{NODE_ROLE}] File '{safe_filename}' berhasil dihapus.")

        # Replikasi penghapusan ke Backup Node
        if NODE_ROLE == "PRIMARY" and safe_filename:
            try:
                with _backup_channel() as channel:
                    stub = securedfs_pb2_grpc.StorageNodeStub(channel)
                    stub.Remove(request, timeout=REPLICATION_TIMEOUT)
            except grpc.RpcError as e:
                print(f"[{NODE_ROLE}] WARNING: Gagal replikasi Remove ke Backup: {e.code().name}")

        return securedfs_pb2.StatusReply(
            success=success,
            message="File berhasil dihapus" if success else "File tidak ditemukan"
        )

    def Replicate(self, request, context):
        return self.Put(request, context)

    def Health(self, request, context):
        return securedfs_pb2.HealthReply(ok=True, role=NODE_ROLE)

def serve():
    port = os.getenv("PORT", "50061")
    interceptors = [CallerAllowlist(ALLOWED_CLIENTS)] if TLS_DIR and ALLOWED_CLIENTS else []
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=10), interceptors=interceptors)
    securedfs_pb2_grpc.add_StorageNodeServicer_to_server(StorageService(), server)
    if TLS_DIR:
        credentials = grpc.ssl_server_credentials(
            [(_load_tls(f"{TLS_NAME}.key"), _load_tls(f"{TLS_NAME}.crt"))],
            root_certificates=_load_tls("ca.crt"),
            require_client_auth=True,
        )
        server.add_secure_port(f'[::]:{port}', credentials)
        izin = ", ".join(sorted(ALLOWED_CLIENTS)) or "semua sertifikat dari CA lab"
        print(f"[{NODE_ROLE}] mTLS aktif ({TLS_NAME}), pemanggil yang diizinkan: {izin}")
    else:
        server.add_insecure_port(f'[::]:{port}')
    print(f"[{NODE_ROLE}] Storage Node aktif di port {port}...")
    server.start()
    server.wait_for_termination()

if __name__ == '__main__':
    serve()
