import sqlite3


def read_items():
    connection = sqlite3.connect('demo.sqlite3')
    return connection.execute('SELECT name FROM items').fetchall()
