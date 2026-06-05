import threading
import time
import webview
from app import app

def start_flask():
    # Run Flask server on localhost only (127.0.0.1) for local security
    # Disable debug and reloader to prevent spawning subprocesses inside PyInstaller
    app.run(host='127.0.0.1', port=5000, debug=False, use_reloader=False)

if __name__ == '__main__':
    # Start the Flask web server in a daemon thread
    flask_thread = threading.Thread(target=start_flask)
    flask_thread.daemon = True
    flask_thread.start()

    # Allow a brief moment for Flask to initialize and bind the port
    time.sleep(0.8)

    # Create a native Cocoa webview window
    webview.create_window(
        title="NetScanner",
        url="http://127.0.0.1:5000",
        width=1120,
        height=720,
        min_size=(900, 600),
        background_color="#161617" # Matches macOS default dark window background
    )

    # Start the webview GUI loop
    webview.start()
