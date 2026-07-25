"""
server/routes/key_routes.py

REST endpoints for public-key directory lookups. Key *registration*
happens over SocketIO (see server/sockets/chat_socket.py) so it's tied
to a live connection, but simple lookups are exposed as REST too for
convenience (e.g. debugging with curl, or a client that wants to
pre-fetch a recipient's key before opening a socket).

Only public keys ever pass through here.
"""

import logging

from flask import Blueprint, jsonify

from server.models.user_model import UserModel

logger = logging.getLogger(__name__)

key_bp = Blueprint("keys", __name__, url_prefix="/keys")


@key_bp.route("/<username>", methods=["GET"])
def get_public_key(username: str):
    pub_key = UserModel.get_public_key(username)
    if not pub_key:
        return jsonify({"error": "Unknown user or no key registered"}), 404
    return jsonify({"username": username, "public_key": pub_key}), 200


@key_bp.route("/online/list", methods=["GET"])
def list_online():
    return jsonify({"online_users": UserModel.list_online_users()}), 200
