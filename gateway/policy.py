import os
import json
import securedfs_pb2 as pb

USERS_FILE = os.getenv("USERS_FILE", "../config/users.json")

ROLE_PERMISSIONS = {
    "admin": ["Upload", "Download", "List", "Delete"],
    "staff": ["Upload", "Download", "List"],
}

with open(USERS_FILE) as f:
    USERS = json.load(f)


def clearance_of(user):
    return pb.Label.Value(USERS[user]["clearance"])


def check_rbac(user, action):
    if user not in USERS:
        return False, f"user '{user}' tidak terdaftar"
    role = USERS[user]["role"]
    if action not in ROLE_PERMISSIONS.get(role, []):
        return False, f"RBAC: role {role} tidak boleh {action}"
    return True, f"RBAC: role {role} boleh {action}"


def check_read(user, label):
    if user not in USERS:
        return False, f"user '{user}' tidak terdaftar"
    clearance = clearance_of(user)
    if clearance < label:
        return False, f"BLP no read-up: clearance {pb.Label.Name(clearance)} < label {pb.Label.Name(label)}"
    return True, f"BLP read: clearance {pb.Label.Name(clearance)} >= label {pb.Label.Name(label)}"


def check_write(user, label):
    if user not in USERS:
        return False, f"user '{user}' tidak terdaftar"
    if label not in pb.Label.values():
        return False, f"label {label} tidak valid"
    clearance = clearance_of(user)
    if label < clearance:
        return False, f"BLP no write-down: label {pb.Label.Name(label)} < clearance {pb.Label.Name(clearance)}"
    return True, f"BLP write: label {pb.Label.Name(label)} >= clearance {pb.Label.Name(clearance)}"


def check_owner(user, existing):
    if existing is None:
        return True, "file baru"
    if existing.owner != user:
        return False, "nama file sudah dipakai user lain, tidak boleh ditimpa"
    return True, "menimpa file milik sendiri"