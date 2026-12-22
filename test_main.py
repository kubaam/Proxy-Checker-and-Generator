"""Checks that every proxy type is really used. Needs no internet access."""
import logging
import socket
import threading
import unittest

import main


class ProxyIsUsedTest(unittest.TestCase):
    def test_request_reaches_the_proxy(self) -> None:
        for protocol in ("http", "https", "socks4", "socks5"):
            for url in ("http://192.0.2.1/", "https://192.0.2.1/"):
                with self.subTest(protocol=protocol, url=url), socket.create_server(("127.0.0.1", 0)) as server:
                    server.settimeout(5)
                    connected = threading.Event()

                    def accept() -> None:
                        try:
                            server.accept()[0].close()
                        except TimeoutError:
                            return
                        connected.set()

                    thread = threading.Thread(target=accept)
                    thread.start()
                    checker = main.ProxyChecker.__new__(main.ProxyChecker)
                    checker.logger = logging.getLogger("test")
                    checker.logger.disabled = True
                    checker.ssl_verify = False
                    checker.strict_ip = False
                    checker.client_ip = None
                    checker.user_agents = ["test"]
                    checker.test_urls = [url]
                    checker.protocol_counts = {protocol: {"valid": 0, "invalid": 0}}
                    port = server.getsockname()[1]
                    result = checker.check_single_proxy(f"{protocol}://127.0.0.1:{port}", retries=1, timeout=2)
                    thread.join()
                    self.assertTrue(connected.is_set())
                    self.assertNotEqual(result["status"], "Valid")


if __name__ == "__main__":
    unittest.main()
