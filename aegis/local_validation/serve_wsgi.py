"""Serve a WSGI application object (Flask, connexion, ...) on loopback without debugger or reloader.
Run with the application's own interpreter, from its project folder:  python serve_wsgi.py module:variable port"""
import importlib
import os
import runpy
import sys

if __name__ == "__main__":
    spec, port = sys.argv[1], int(sys.argv[2])
    sys.path.insert(0, os.getcwd())
    module, _, name = spec.partition(":")
    path = os.path.join(os.getcwd(), *module.split(".")) + ".py"
    if os.path.exists(path):
        # the entry file runs the way the app is normally started (as the main script), so its own imports of
        # itself work as intended; a name other than __main__ keeps its development server from starting
        app = runpy.run_path(path, run_name="__vulnix_entry__")[name]
    else:
        app = getattr(importlib.import_module(module), name)
    try:
        from werkzeug.serving import run_simple
        run_simple("127.0.0.1", port, app, use_reloader=False, use_debugger=False, threaded=True)
    except ImportError:
        from wsgiref.simple_server import make_server
        make_server("127.0.0.1", port, app).serve_forever()
