const assert = require("node:assert/strict");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright-core");

async function run() {
  const browser = await chromium.launch({ executablePath: process.env.PURLIN_CHROME });
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto(pathToFileURL(path.join(__dirname, "index.html")).href);
    const active = name => page.evaluate(attribute => document.activeElement.getAttribute(attribute), name);
    async function tabTo(id) {
      for (let i = 0; i < 18; i++) {
        if (await active("data-topology-control") === id) return;
        await page.keyboard.press("Tab");
      }
      assert.fail(`Tab never reached ${id}`);
    }
    await tabTo("link-l2-s1");
    assert.equal(await active("aria-label"), "Cut link l2-s1");
    await page.keyboard.press("Space");
    assert.equal(await active("data-topology-control"), "link-l2-s1");
    assert.equal(await active("aria-label"), "Restore link l2-s1");
    assert.equal(await page.locator("#val-fib-ecmp").innerText(), "1 (Failover)");
    await page.keyboard.press("Enter");
    assert.equal(await active("aria-label"), "Cut link l2-s1");
    assert.equal(await page.locator("#val-fib-ecmp").innerText(), "2 (ECMP)");
    await tabTo("node-leaf1");
    assert.equal(await active("aria-pressed"), "false");
    await page.keyboard.press("Enter");
    assert.equal(await active("data-topology-control"), "node-leaf1");
    assert.equal(await active("aria-pressed"), "true");
    assert.equal(await page.locator('[data-topology-control="node-leaf2"]').getAttribute("aria-pressed"), "false");
    await page.locator("#btn-reset").focus();
    await page.keyboard.press("Enter");
    assert.equal(await active("id"), "btn-reset");
    assert.equal(await page.locator('[data-topology-control="node-leaf1"]').getAttribute("aria-pressed"), "false");
    assert.equal(await page.locator('[data-topology-control="node-leaf2"]').getAttribute("aria-pressed"), "true");
    assert.deepEqual(errors, []);
    console.log("Keyboard topology journey passed in Chromium");
  } finally {
    await browser.close();
  }
}

run().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
