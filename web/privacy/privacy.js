'use strict';
const v4 = '192.0.2.17';
const examples = {
  home: [['laptop', 'Sam’s laptop', 'Kitchen · 9 am', v4], ['phone', 'Jo’s phone', 'Porch · 9 am', v4]],
  provider: [['house', 'Sam’s house', 'Halifax · 9 am', '198.51.100.24'], ['flat', 'Jo’s apartment', 'Halifax · 9 am', '198.51.100.24']],
  reassigned: [['house', 'Sam’s home', 'April 1', '203.0.113.8'], ['flat', 'Jo’s home', 'July 1', '203.0.113.8']],
  temporary: [['phone', 'Jo’s phone', 'Monday', '2001:db8:7:1:af19:82c0:119a:cd84'], ['phone', 'Jo’s phone', 'Tuesday', '2001:db8:7:1:185d:ba09:970e:d421']]
};
const find = selector => document.querySelector(selector);
function render() {
  const hash = location.hash.slice(1);
  const key = Object.hasOwn(examples, hash) ? hash : 'home';
  const visits = examples[key];
  const verdict = visits[0][3] === visits[1][3] ? 'The same address twice' : 'Two different addresses';
  document.querySelectorAll('.demo nav a').forEach(link => {
    if (link.hash === '#' + key) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
  document.querySelectorAll('.visit').forEach((node, i) => {
    const [icon, who, when, address] = visits[i];
    node.querySelector('use').setAttribute('href', '#' + icon);
    node.querySelector('b').textContent = who;
    node.querySelector('small').textContent = when;
    const code = node.querySelector('code');
    code.replaceChildren();
    const groups = address.split(':');
    groups.forEach((group, index) => {
      if (index) code.append(':', document.createElement('wbr'));
      code.append(group);
    });
  });
  find('.verdict strong').textContent = verdict;
  find('#description').textContent = visits.map(([, who, when, address]) => [who, when, address].join(', ')).join('. ') + '. ' + verdict + '. ';
  find('#lesson').textContent = find('#' + key + ' h3').textContent;
  find('#detail').textContent = find('#' + key + ' p').textContent;
  find('#permalink').hash = key;
}
render();
window.addEventListener('hashchange', render);
find('.handout').classList.add('print-only');
find('.demo').hidden = false;
find('#print').hidden = false;
find('#print').addEventListener('click', () => window.print());
