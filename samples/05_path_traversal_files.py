"""Gestor de archivos subidos por usuarios."""

import os
import shutil
import tarfile
import tempfile

BASE_DIR = "uploads_demo"


def read_user_file(filename: str) -> str:
    path = os.path.join(BASE_DIR, filename)
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def save_upload(filename: str, content: bytes) -> str:
    path = BASE_DIR + "/" + filename
    with open(path, "wb") as handle:
        handle.write(content)
    os.chmod(path, 0o777)
    return path


def extract_package(archive_path: str) -> None:
    with tarfile.open(archive_path) as package:
        package.extractall(BASE_DIR)


def compress_folder(folder: str) -> None:
    os.system("tar -czf backup.tar.gz " + os.path.join(BASE_DIR, folder))


def export_report(lines: list[str]) -> str:
    temp_path = tempfile.mktemp(suffix=".txt")
    with open(temp_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    return temp_path


def delete_user_file(filename: str) -> bool:
    try:
        os.remove(os.path.join(BASE_DIR, filename))
        return True
    except:
        return False


if __name__ == "__main__":
    os.makedirs(BASE_DIR, exist_ok=True)
    name = input("Archivo a leer: ")
    print(read_user_file(name))
