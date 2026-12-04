
import sqlite3
from flask import Flask, request, jsonify, abort

app = Flask(__name__)
DATABASE = "demo_accounts.db"


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialise_database():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS demo_users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                email TEXT NOT NULL
            )
        """)

        db.executemany("""
            INSERT OR IGNORE INTO demo_users
            (id, username, email) VALUES (?, ?, ?)
        """, [
            (1, "alice", "alice@example.test"),
            (2, "bob", "bob@example.test"),
            (3, "charlie", "charlie@example.test")
        ])


# VULNERABILITY 1: IDOR
# No check that the requested account belongs
# to the currently authenticated user.
@app.route("/account/<int:account_id>")
def account(account_id):
    with get_db() as db:
        user = db.execute(
            "SELECT id, username, email "
            "FROM demo_users WHERE id = ?",
            (account_id,)
        ).fetchone()

    if user is None:
        abort(404)

    return jsonify(dict(user))


# VULNERABILITY 2: SQL INJECTION
# User input is concatenated into an SQL query.
@app.route("/search")
def search():
    username = request.args.get("username", "")

    query = (
        "SELECT id, username, email "
        "FROM demo_users WHERE username = '"
        + username + "'"
    )

    try:
        with get_db() as db:
            results = db.execute(query).fetchall()

        return jsonify({
            "query": query,
            "results": [dict(row) for row in results]
        })

    except sqlite3.Error as error:
        return jsonify({"error": str(error)}), 400


if __name__ == "__main__":
    initialise_database()
    app.run(host="127.0.0.1", port=5001, debug=False)
