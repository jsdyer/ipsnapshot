"""Run after the offline build with Playwright and Chromium installed."""
from http.server import ThreadingHTTPServer,SimpleHTTPRequestHandler
from threading import Thread
from functools import partial
from pathlib import Path
import os
from playwright.sync_api import sync_playwright

def main():
    server=ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=Path(__file__).resolve().parents[1]/'dist'))
    Thread(target=server.serve_forever,daemon=True).start()
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH'))
        page=browser.new_page(viewport={'width':360,'height':820})
        requests=[]
        def answer(route):
            requests.append(route.request.url)
            route.fulfill(json={'ip':'8.8.8.8','ports':[53]},headers={'Access-Control-Allow-Origin':'*'})
        page.route('https://internetdb.shodan.io/**',answer)
        page.goto(f'http://127.0.0.1:{server.server_port}/#ip=8.8.8.8')
        assert page.input_value('#address')=='8.8.8.8' and not requests
        assert page.locator('#evidence a').first.get_attribute('href')=='https://isc.sans.edu/ipinfo/8.8.8.8'
        assert page.locator('a[href="https://viz.greynoise.io/ip/8.8.8.8"]').count()==1
        assert page.locator('a[href="https://www.virustotal.com/gui/ip-address/8.8.8.8"]').count()==1
        page.fill('#address','2606:4700:4700::1111')
        assert page.locator('#evidence a[href*="greynoise"]').count()==0
        page.fill('#address','192.168.0.1')
        assert page.locator('#evidence a').count()==0
        page.fill('#address','8.8.8.8')
        page.click('#submit')
        page.wait_for_selector('#report')
        assert requests==['https://internetdb.shodan.io/8.8.8.8']
        page.fill('#address','1.1.1.1')
        assert page.locator('#report').is_hidden() and '#' not in page.url
        page.evaluate("location.hash='ip=127.0.0.1'")
        page.wait_for_function("document.querySelector('#address').value===''")
        assert page.locator('#context').is_hidden() and len(requests)==1
        browser.close()
    server.shutdown()

if __name__=='__main__':
    main()
