import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const source = readFileSync(new URL("./app.js", import.meta.url), "utf8");

function openConsole() {
  const document = { activeElement: null };
  const stub = () => ({
    style: {}, children: [], textContent: "", html: "",
    get innerHTML() { return this.html; },
    set innerHTML(value) { this.html = value; this.children = []; },
    attributes: new Map(),
    setAttribute(name, value) { this.attributes.set(name, String(value)); },
    getAttribute(name) { return this.attributes.get(name) ?? null; },
    focus() { document.activeElement = this; },
    appendChild(child) { this.children.push(child); }
  });
  const elements = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [id, stub()]));
  for (const id of ["peer-table", "rib-table", "fib-table"]) elements.set(`#${id} tbody`, stub());
  Object.assign(document, {
      getElementById: id => elements.get(id),
      querySelector: selector => elements.get(selector),
      createElementNS: stub,
  });
  vm.runInNewContext(source, { document });
  return { document, elements };
}

test("tenant FIB status agrees with the route table through withdraw, failure and reset", () => {
  const { elements } = openConsole();
  const click = id => elements.get(id).onclick();
  const status = () => elements.get("val-fib-ecmp").textContent;
  const present = () => elements.get("#fib-table tbody").innerHTML.includes("10.101.0.0/16");

  click("btn-inject-prefix");
  assert.equal(present(), false);
  assert.equal(status(), "0 (Withdrawn)");
  click("btn-toggle-l2s1");
  assert.equal(status(), "0 (Withdrawn)");
  click("btn-inject-prefix");
  assert.equal(present(), true);
  assert.equal(status(), "1 (Failover)");
  // The SVG also lets the operator cut the second path.
  const links = elements.get("svg-links").children;
  const secondPath = links.findIndex(node => node.textContent === "l2-s2");
  assert.ok(secondPath > 0);
  links[secondPath - 1].onclick();
  assert.equal(present(), false);
  assert.equal(status(), "0 (Unreachable)");
  click("btn-reset");
  assert.equal(present(), true);
  const firstPathLabel = () => {
    const nodes = elements.get("svg-links").children;
    const index = nodes.findIndex(node => node.textContent === "l2-s1");
    assert.ok(index > 0);
    return nodes[index - 1];
  };
  firstPathLabel().onclick();
  assert.equal(status(), "1 (Failover)");
  assert.equal(elements.get("btn-toggle-l2s1").textContent, "Restore Link L2-S1");
  click("btn-toggle-l2s1");
  assert.equal(status(), "2 (ECMP)");
  assert.equal(elements.get("btn-toggle-l2s1").textContent, "Cut Link L2-S1");
  assert.equal(status(), "2 (ECMP)");
  assert.equal(elements.get("btn-inject-prefix").textContent, "Withdraw 10.101.0.0/16");
});

test("keyboard activates topology controls without losing focus on redraw", () => {
  const { document, elements } = openConsole();
  const control = (group, id) => elements.get(group).children.find(
    node => node.getAttribute("data-topology-control") === id);
  const activate = (node, key, repeat = false) => {
    let prevented = false;
    node.onkeydown({ key, repeat, preventDefault() { prevented = true; } });
    assert.equal(prevented, true);
  };
  const link = () => control("svg-links", "link-l2-s1");
  const node = () => control("svg-nodes", "node-leaf1");
  assert.equal(link()?.getAttribute("tabindex"), "0");
  assert.equal(link().getAttribute("role"), "button");
  assert.equal(link().getAttribute("aria-label"), "Cut link l2-s1");
  link().focus();
  activate(link(), " ");
  assert.equal(link().getAttribute("aria-label"), "Restore link l2-s1");
  assert.equal(document.activeElement, link());
  activate(link(), " ", true);
  assert.equal(link().getAttribute("aria-label"), "Restore link l2-s1");
  activate(link(), "Enter");
  assert.equal(link().getAttribute("aria-label"), "Cut link l2-s1");
  assert.equal(document.activeElement, link());

  assert.equal(node().getAttribute("tabindex"), "0");
  assert.equal(node().getAttribute("aria-pressed"), "false");
  node().focus();
  activate(node(), "Enter");
  assert.equal(node().getAttribute("aria-pressed"), "true");
  assert.equal(document.activeElement, node());
});

test("reset restores the initial selection along with links and prefix", () => {
  const { elements } = openConsole();
  const leaf = id => elements.get("svg-nodes").children.find(
    node => node.getAttribute("data-topology-control") === id);
  leaf("node-leaf1").onclick();
  elements.get("btn-toggle-l2s1").onclick();
  elements.get("btn-inject-prefix").onclick();
  assert.equal(leaf("node-leaf1").getAttribute("aria-pressed"), "true");
  assert.equal(elements.get("val-fib-ecmp").textContent, "0 (Withdrawn)");

  elements.get("btn-reset").onclick();

  assert.equal(leaf("node-leaf1").getAttribute("aria-pressed"), "false");
  assert.equal(leaf("node-leaf2").getAttribute("aria-pressed"), "true");
  assert.equal(elements.get("val-fib-ecmp").textContent, "2 (ECMP)");
  assert.equal(elements.get("val-peers").textContent, "6 / 6");
});


test("connected routes disappear when their own physical link is down", () => {
  const { elements } = openConsole();
  const route = subnet => ["#rib-table tbody", "#fib-table tbody"].map(
    id => elements.get(id).innerHTML.includes(subnet));
  assert.deepEqual(route("10.0.21.0/30"), [true, true]);
  assert.deepEqual(route("10.0.22.0/30"), [true, true]);
  elements.get("btn-toggle-l2s1").onclick();
  assert.deepEqual(route("10.0.21.0/30"), [false, false]);
  assert.deepEqual(route("10.0.22.0/30"), [true, true]);
  elements.get("svg-links").children.find(
    node => node.getAttribute("data-topology-control") === "link-l2-s2").onclick();
  assert.deepEqual(route("10.0.22.0/30"), [false, false]);
  elements.get("btn-reset").onclick();
  assert.deepEqual(route("10.0.21.0/30"), [true, true]);
  assert.deepEqual(route("10.0.22.0/30"), [true, true]);
});

test("tenant paths require both ends of the selected spine and withdrawals clear received prefix counts", () => {
  const { elements } = openConsole();
  const clickLink = id => elements.get("svg-links").children.find(
    node => node.getAttribute("data-topology-control") === "link-" + id).onclick();
  const status = () => elements.get("val-fib-ecmp").textContent;
  const ribs = () => elements.get("#rib-table tbody").innerHTML;
  const peers = () => elements.get("#peer-table tbody").innerHTML;
  clickLink("l1-s1");
  assert.equal(status(), "1 (Failover)");
  assert.equal((ribs().match(/65100 65011/g) || []).length, 1);
  assert.match(ribs(), /10\.0\.21\.0\/30/); // directly connected still
  clickLink("l1-s2");
  assert.equal(status(), "0 (Unreachable)");
  assert.ok(!ribs().includes("10.101.0.0/16"));
  assert.equal((peers().match(/ESTABLISHED/g) || []).length, 2);
  assert.equal((peers().match(/<td>0<\/td>/g) || []).length, 2);
  elements.get("btn-reset").onclick();
  elements.get("btn-inject-prefix").onclick();
  assert.equal((peers().match(/<td>0<\/td>/g) || []).length, 2);
});
