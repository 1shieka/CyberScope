"""`cyberscope` command: serve the local web UI."""
import argparse
import os


def main(argv=None):
    parser = argparse.ArgumentParser(prog='cyberscope', description='Map the attack surface of a codebase from source. Serves the local web UI.')
    parser.add_argument('--host', default='127.0.0.1', help='interface to bind (default: 127.0.0.1)')
    parser.add_argument('--port', type=int, default=8000, help='port to listen on (default: 8000)')
    parser.add_argument('--data-dir', help='where scan results are stored (default: ./.cyberscope)')
    args = parser.parse_args(argv)
    if args.data_dir:
        os.environ['CYBERSCOPE_DATA_DIR'] = args.data_dir
    import uvicorn
    print(f'CyberScope running at http://{"localhost" if args.host in {"127.0.0.1", "0.0.0.0"} else args.host}:{args.port}')
    uvicorn.run('cyberscope.app:app', host=args.host, port=args.port, workers=1, log_level='warning')


if __name__ == '__main__':
    main()
