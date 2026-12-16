import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const source = readFileSync(new URL("./app.js", import.meta.url), "utf8");

test("tenant FIB status agrees with the route table through withdraw, failure and reset", () => {
  const stub = () => ({
    style: {}, children: [], textContent: "", html: "",
    get innerHTML() { return this.html; },
    set innerHTML(value) { this.html = value; this.children = []; },
    setAttribute() {},
    appendChild(child) { this.children.push(child); }
  });
  const elements = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [id, stub()]));
  for (const id of ["peer-table", "rib-table", "fib-table"]) elements.set(`#${id} tbody`, stub());
  vm.runInNewContext(source, {
    document: {
      getElementById: id => elements.get(id),
      querySelector: selector => elements.get(selector),
      createElementNS: stub,
    }
  });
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
