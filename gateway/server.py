import os
import grpc
from concurrent import futures
import securedfs_pb2 as pb
import securedfs_pb2_grpc as rpc
import policy
import audit

PORT = os.getenv("PORT", "50051")
PRIMARY_ADDR = os.getenv("PRIMARY_ADDR", "localhost:50061")
BACKUP_ADDR = os.getenv("BACKUP_ADDR", "localhost:50062")
CERT_DIR = os.getenv("CERT_DIR", "../certs")
# B-01 (UAS): STORAGE_TLS=1 membuat gateway memanggil storage lewat mTLS. Tanpa variabel ini
# perilakunya sama dengan UTS (insecure_channel), jadi docker compose lama tetap jalan.
STORAGE_TLS = os.getenv("STORAGE_TLS", "") == "1"
TIMEOUT = 10
READ_TIMEOUT = 3
FAILOVER_CODES = (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED)


def load(name):
    with open(os.path.join(CERT_DIR, name), "rb") as f:
        return f.read()


def storage_channel(addr):
    if not STORAGE_TLS:
        return grpc.insecure_channel(addr)
    # Sertifikat gateway (EKU clientAuth) dipakai sebagai identitas gateway di depan storage
    credentials = grpc.ssl_channel_credentials(
        root_certificates=load("ca.crt"),
        private_key=load("gateway.key"),
        certificate_chain=load("gateway.crt"),
    )
    return grpc.secure_channel(addr, credentials)


def error_message(e):
    if e.code() == grpc.StatusCode.NOT_FOUND:
        return "File tidak ditemukan"
    if e.code() == grpc.StatusCode.DATA_LOSS:
        return f"INTEGRITY ERROR: {e.details()}"
    if e.code() in FAILOVER_CODES:
        return "Storage node tidak bisa dihubungi"
    return f"Error dari storage: {e.code().name}"


class GatewayService(rpc.GatewayServicer):
    def __init__(self):
        self.primary = rpc.StorageNodeStub(storage_channel(PRIMARY_ADDR))
        self.backup = rpc.StorageNodeStub(storage_channel(BACKUP_ADDR))

    def get_user(self, context):
        return context.auth_context()["x509_common_name"][0].decode()

    def log(self, context, user, action, filename, decision, reason, result=""):
        audit.write(user, action, filename, decision, reason, result, context.peer())

    def authorize(self, context, user, action, filename, checks):
        for allowed, reason in checks:
            if not allowed:
                self.log(context, user, action, filename, "DENY", reason)
                return False, reason
        return True, "; ".join(reason for _, reason in checks)

    def read_with_failover(self, rpc_name, request):
        try:
            return getattr(self.primary, rpc_name)(request, timeout=READ_TIMEOUT)
        except grpc.RpcError as e:
            if e.code() not in FAILOVER_CODES:
                raise
            print(f"[GATEWAY] Primary offline ({e.code().name}), {rpc_name} dialihkan ke Backup")
            return getattr(self.backup, rpc_name)(request, timeout=TIMEOUT)

    def find_file(self, filename):
        name = os.path.basename(filename)
        for f in self.primary.ListFiles(pb.ListRequest(), timeout=TIMEOUT).files:
            if f.filename == name:
                return f
        return None

    def Upload(self, request, context):
        user = self.get_user(context)
        try:
            existing = self.find_file(request.filename)
        except grpc.RpcError as e:
            return pb.StatusReply(success=False, message=f"Upload gagal: {error_message(e)}")

        allowed, reason = self.authorize(context, user, "Upload", request.filename, [
            policy.check_rbac(user, "Upload"),
            policy.check_write(user, request.label),
            policy.check_owner(user, existing),
        ])
        if not allowed:
            return pb.StatusReply(success=False, message=f"DITOLAK - {reason}")

        info = pb.FileInfo(filename=request.filename, label=request.label, owner=user,
                           size=len(request.content), sha256=request.sha256)
        try:
            reply = self.primary.Put(pb.PutRequest(info=info, content=request.content), timeout=TIMEOUT)
        except grpc.RpcError as e:
            reply = pb.StatusReply(success=False, message=f"Upload gagal: {error_message(e)}")
        self.log(context, user, "Upload", request.filename, "ALLOW", reason, reply.message)
        return reply

    def Download(self, request, context):
        user = self.get_user(context)
        rbac = policy.check_rbac(user, "Download")
        allowed, reason = self.authorize(context, user, "Download", request.filename, [rbac])
        if not allowed:
            return pb.DownloadReply(success=False, message=f"DITOLAK - {reason}")

        try:
            reply = self.read_with_failover("Get", request)
        except grpc.RpcError as e:
            self.log(context, user, "Download", request.filename, "ALLOW", reason, error_message(e))
            return pb.DownloadReply(success=False, message=error_message(e))

        allowed, reason = self.authorize(context, user, "Download", request.filename, [
            rbac,
            policy.check_read(user, reply.info.label),
        ])
        if not allowed:
            return pb.DownloadReply(success=False, message=f"DITOLAK - {reason}")

        self.log(context, user, "Download", request.filename, "ALLOW", reason, f"dilayani {reply.served_by}")
        return reply

    def List(self, request, context):
        user = self.get_user(context)
        allowed, reason = self.authorize(context, user, "List", "*", [policy.check_rbac(user, "List")])
        if not allowed:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, f"DITOLAK - {reason}")

        try:
            reply = self.read_with_failover("ListFiles", request)
        except grpc.RpcError as e:
            context.abort(grpc.StatusCode.UNAVAILABLE, error_message(e))

        visible = [f for f in reply.files if policy.check_read(user, f.label)[0]]
        self.log(context, user, "List", "*", "ALLOW", reason, f"{len(visible)} dari {len(reply.files)} file terlihat")
        return pb.ListReply(files=visible)

    def Delete(self, request, context):
        user = self.get_user(context)
        allowed, reason = self.authorize(context, user, "Delete", request.filename, [policy.check_rbac(user, "Delete")])
        if not allowed:
            return pb.StatusReply(success=False, message=f"DITOLAK - {reason}")

        try:
            reply = self.primary.Remove(request, timeout=TIMEOUT)
        except grpc.RpcError as e:
            reply = pb.StatusReply(success=False, message=f"Delete gagal: {error_message(e)}")
        self.log(context, user, "Delete", request.filename, "ALLOW", reason, reply.message)
        return reply


def serve():
    credentials = grpc.ssl_server_credentials(
        [(load("gateway.key"), load("gateway.crt"))],
        root_certificates=load("ca.crt"),
        require_client_auth=True,
    )
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))
    rpc.add_GatewayServicer_to_server(GatewayService(), server)
    server.add_secure_port(f"[::]:{PORT}", credentials)
    server.start()
    print(f"Gateway (mTLS + RBAC + BLP + Audit) running on port {PORT} (primary={PRIMARY_ADDR}, backup={BACKUP_ADDR})")
    print(f"Koneksi ke storage: {'mTLS (sertifikat gateway)' if STORAGE_TLS else 'tanpa TLS'}")
    print(f"Audit log: {os.path.abspath(audit.AUDIT_FILE)}")
    server.wait_for_termination()


if __name__ == "__main__":
    serve()