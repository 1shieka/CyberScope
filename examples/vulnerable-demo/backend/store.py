import sqlite3

db = sqlite3.connect("notes.db")


def search_notes(term):
    query = "SELECT id, title FROM notes WHERE title LIKE '%" + term + "%'"
    return db.execute(query).fetchall()


def get_note(note_id):
    return db.execute("SELECT id, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()


def delete_all():
    db.execute("DELETE FROM notes")
    db.commit()
