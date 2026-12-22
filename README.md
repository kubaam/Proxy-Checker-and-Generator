# Proxy Checker and Generator

A Python desktop app that tests lists of HTTP and HTTPS proxies in parallel and saves the ones that work. It can also generate random addresses to test.

[![License](https://img.shields.io/github/license/kubaam/Proxy-Checker-and-Generator)](LICENSE)
[![Stars](https://img.shields.io/github/stars/kubaam/Proxy-Checker-and-Generator)](https://github.com/kubaam/Proxy-Checker-and-Generator/stargazers)
[![Last commit](https://img.shields.io/github/last-commit/kubaam/Proxy-Checker-and-Generator)](https://github.com/kubaam/Proxy-Checker-and-Generator/commits/main)

> **SOCKS4 and SOCKS5 checks do not work yet.** The checkboxes exist, but the test request does not go through the SOCKS proxy. See [Known issues](#known-issues).

## Quick start

You need Python 3.9 or newer with `tkinter` (included in the python.org installers; on Debian/Ubuntu run `sudo apt-get install python3-tk`).

```bash
git clone https://github.com/kubaam/Proxy-Checker-and-Generator.git
cd Proxy-Checker-and-Generator
pip install requests
python main.py
```

`requests` is the only package the code needs. `requirements.txt` also lists packages that are not used, and one of them (`winloop`) is for Windows only.

## Check your own list

1. Create a text file with one proxy per line, including the protocol:

   ```text
   http://203.0.113.10:8080
   https://203.0.113.11:443
   ```

2. Tick the protocols you want. Lines with other protocols are skipped when the file loads.
3. Click **Load**, pick the file, then click **Start**.
4. Click **Stop** when you are done. By default the list is checked again and again; turn off **Continuous Mode** in **Settings** for a single pass.

Lines without `protocol://`, with a hostname, or with a username and password are skipped.

## Generate random addresses

Click **Start** without loading a list. The app tests random IPv4 addresses on common proxy ports, 50 per batch.

Almost none of these will be working proxies. The addresses are not filtered, so private and reserved ranges appear too. This mode also sends traffic to machines you do not own, which your provider or local law may not allow. Use a list you have permission to test when you can.

## Output

| Where | Content |
| --- | --- |
| `validated_proxies/valid_proxies.txt` | Every valid proxy, added automatically as `protocol://ip:port` |
| **Save Results** button | One file per protocol, such as `http.txt`, with `ip:port` lines |
| `proxy_checker.log` | Details of each attempt, up to 5 MB per file with 3 backups |

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| Retries | `0` | Number of attempts; `0` and `1` both mean one |
| Timeout (s) | `10` | Time limit for each request |
| Concurrency | `20` | Proxies checked at the same time |
| Enable Geolocation | on | Looks up city, country, provider and time zone of valid proxies |
| Continuous Mode | on | Repeats a loaded list until you stop it |
| SSL Verify | off | Checks TLS certificates (on the **Checker** tab) |

Settings last until you close the app.

## How it works

At startup the app asks httpbin.org for your public IP. For each proxy it then requests your visible IP from httpbin.org and ipinfo.io. A proxy is valid if the reply contains an IP that differs from yours. Locations come from ip-api.com, with geojs.io, ipwhois.app and ipapi.co as fallbacks when a request fails.

The code also has a strict mode, where the reply must match the proxy's own IP. It is off and has no switch in the window; set `"strict_ip": True` in `ProxyCheckerGUI.__init__` to use it.

## Known issues

- SOCKS4 and SOCKS5 proxies are tested over your direct connection, so they normally show as invalid.
- If the startup IP lookup fails, the app cannot recognize your own address and can mark dead proxies as valid. If the log says `Failed to get client IP`, restart before you trust any results.
- **Stop** cancels waiting checks at once. Requests already running finish or time out in the background.
- With **SSL Verify** off, certificates are not checked. Do not send passwords through a proxy you do not trust.

## Contributing

[Issues](https://github.com/kubaam/Proxy-Checker-and-Generator/issues) and pull requests are welcome.

If the tool is useful to you, you can support it through [PayPal](https://paypal.me/JakubAmbrus).

## License

[MIT](LICENSE)
