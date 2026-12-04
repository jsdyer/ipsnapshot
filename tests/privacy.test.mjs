import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const read = file => readFileSync(new URL('../web/' + file, import.meta.url), 'utf8');
const html = read('privacy/index.html');
const css = read('privacy/privacy.css');
const js = read('privacy/privacy.js');
test('guide is linked, self-contained and readable as a printed or script-free handout', () => {
  assert.match(read('index.html'), /href="\.\/privacy\/"/);
  assert.match(html, /default-src 'none'; script-src 'self'; style-src 'self'/);
  assert.doesNotMatch(html, /<form|<input|<script src="https:/);
  assert.doesNotMatch(js, /fetch\(|XMLHttpRequest|localStorage|sessionStorage|sendBeacon/);
  assert.match(css, /@media print[\s\S]*header,\.demo,\.skip \{ display:none/);
  assert.match(css, /@media screen \{ \.print-only \{ display:none/);
});
test('each example links to its explanation and uses only documentation addresses', () => {
  const examples = vm.runInNewContext(js.slice(0, js.indexOf('const find')) + 'examples');
  assert.equal(Object.keys(examples).length, 4);
  for (const [key, visits] of Object.entries(examples)) {
    assert.ok(html.includes('href="#' + key + '"'));
    assert.ok(html.includes('<article id="' + key + '"><h3>'));
    assert.equal(visits.length, 2);
    for (const [icon,,, address] of visits) {
      assert.ok(html.includes('<g id="' + icon + '">'));
      assert.match(address, /^(?:192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8:)/);
    }
    assert.equal(visits[0][3] === visits[1][3], key !== 'temporary');
  }
});
