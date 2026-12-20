import hashlib
import os


def archive_name(label):
    digest = hashlib.md5(label.encode()).hexdigest()[:8]
    return f"/tmp/notes-{label}-{digest}.tar.gz"


def export_archive(label):
    target = archive_name(label)
    os.system("tar czf " + target + " /srv/notes")
    return {"archive": target}
