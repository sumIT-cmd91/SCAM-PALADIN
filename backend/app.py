"""Initial Flask backend application for SCAM PALADIN."""

from urllib.parse import urlparse

from flask import Flask, jsonify, request


def create_app() -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__)
    app.json.sort_keys = False

    @app.after_request
    def add_cors_headers(response):
        """Allow cross-origin requests from the local frontend."""
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        return response

    register_routes(app)
    register_error_handlers(app)
    return app


def validate_url(url: object) -> tuple[bool, str | None]:
    """Validate that the provided URL is a non-empty HTTP/HTTPS URL with a hostname."""
    if not isinstance(url, str):
        return False, "The 'url' field must be a string."
    cleaned_url = url.strip()
    if not cleaned_url:
        return False, "The 'url' field cannot be empty."
    parsed = urlparse(cleaned_url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return False, "Invalid URL. Must include a valid http:// or https:// scheme and hostname."
    return True, None


def register_routes(app: Flask) -> None:
    """Register all API routes on the Flask application."""

    @app.route("/", methods=["GET"])
    def index():
        return jsonify({
            "message": "Welcome to the SCAM PALADIN API",
            "application": "SCAM PALADIN",
            "version": "0.1.0",
        }), 200

    @app.route("/api/health", methods=["GET"])
    def health_check():
        return jsonify({
            "status": "healthy",
            "application": "SCAM PALADIN",
        }), 200

    @app.route("/api/scan/url", methods=["POST"])
    def scan_url():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({
                "success": False,
                "error": "Bad Request",
                "message": "Request body must be valid JSON.",
            }), 400
        if "url" not in data:
            return jsonify({
                "success": False,
                "error": "Bad Request",
                "message": "Missing required 'url' field in JSON body.",
            }), 400
        raw_url = data["url"]
        is_valid, error_message = validate_url(raw_url)
        if not is_valid:
            return jsonify({
                "success": False,
                "error": "Bad Request",
                "message": error_message,
            }), 400
        return jsonify({
            "success": True,
            "message": "URL received successfully",
            "submitted_url": raw_url.strip(),
        }), 200


def register_error_handlers(app: Flask) -> None:
    """Register JSON error handlers for common HTTP and server errors."""

    @app.errorhandler(404)
    def not_found(_error):
        return jsonify({
            "error": "Not Found",
            "message": "The requested endpoint does not exist.",
        }), 404

    @app.errorhandler(405)
    def method_not_allowed(_error):
        return jsonify({
            "error": "Method Not Allowed",
            "message": "The HTTP method is not allowed for this endpoint.",
        }), 405

    @app.errorhandler(500)
    def internal_server_error(_error):
        return jsonify({
            "error": "Internal Server Error",
            "message": "An unexpected error occurred on the server.",
        }), 500


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
