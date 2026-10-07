import hashlib
import grpc
import securedfs_pb2 as pb
import securedfs_pb2_grpc as rpc


def run():
    primary = rpc.StorageNodeStub(grpc.insecure_channel("localhost:50061"))
    backup = rpc.StorageNodeStub(grpc.insecure_channel("localhost:50062"))

    print("Health:", primary.Health(pb.HealthRequest()).role, "&", backup.Health(pb.HealthRequest()).role)

    data = b"halo dari richard"
    info = pb.FileInfo(filename="halo.txt", label=pb.SECRET, owner="alice",
                       size=len(data), sha256=hashlib.sha256(data).hexdigest())
    print("Put:", primary.Put(pb.PutRequest(info=info, content=data)).message)

    print("List:", [(f.filename, pb.Label.Name(f.label)) for f in primary.ListFiles(pb.ListRequest()).files])

    reply = primary.Get(pb.FileRequest(filename="halo.txt"))
    print("Get primary:", reply.content, "| label:", pb.Label.Name(reply.info.label), "| served_by:", reply.served_by)

    reply = backup.Get(pb.FileRequest(filename="halo.txt"))
    print("Get backup :", reply.content, "| served_by:", reply.served_by)

    try:
        primary.Get(pb.FileRequest(filename="ngawur.txt"))
    except grpc.RpcError as e:
        print("Get ngawur :", e.code().name, "-", e.details())

    print("Remove:", primary.Remove(pb.FileRequest(filename="halo.txt")).message)


if __name__ == "__main__":
    run()