import { readdir, readFile } from "node:fs/promises";
import path from "node:path";

import { type Browser, expect, type Page, test } from "@playwright/test";

import { e2eSmsOutboxDir } from "../playwright.config";
import { signInAsAdministrator } from "./support/admin-session";
import { extractLink, waitForEmail } from "./support/outbox";
import { writeSamplePdf } from "./support/sample-pdf";

// Texting signers their link, through the whole app. Runs after
// signing-flow.spec.ts, which sets up the install and its administrator.
// The test server texts through SMS_DRIVER=capture (playwright.config.ts).

type Person = { email: string; name: string; phone?: string };

async function readTexts(to: string): Promise<string[]> {
  const files = await readdir(e2eSmsOutboxDir).catch(() => [] as string[]);
  const texts = await Promise.all(
    files
      .filter((name) => name.endsWith(".json"))
      .sort()
      .map(
        async (name) =>
          JSON.parse(
            await readFile(path.join(e2eSmsOutboxDir, name), "utf8"),
          ) as { body: string; to: string },
      ),
  );

  return texts.filter((text) => text.to === to).map((text) => text.body);
}

/** Waits until `to` has had `count` texts, and returns them oldest first. */
async function waitForTexts(to: string, count: number): Promise<string[]> {
  const deadline = Date.now() + 30_000;

  for (;;) {
    const texts = await readTexts(to);

    if (texts.length >= count) {
      return texts;
    }

    if (Date.now() > deadline) {
      throw new Error(
        `${String(texts.length)} of ${String(count)} texts to ${to} arrived.`,
      );
    }

    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

function linkIn(text: string): string {
  return text.match(/https?:\/\/\S+\/sign\/\S+/)![0];
}

async function startEnvelope(
  page: Page,
  title: string,
  pdfPath: string,
  people: readonly Person[],
) {
  await signInAsAdministrator(page);
  await page.goto("/envelopes/new");
  await page.getByLabel("Envelope title").fill(title);
  await page.getByLabel("Upload PDF").setInputFiles(pdfPath);
  await page.getByRole("button", { name: "Next ->" }).click();
  await expect(page).toHaveURL(/\/signers$/);

  for (const [index, person] of people.entries()) {
    const order = String(index + 1);

    if (index > 0) {
      await page.getByRole("button", { name: "+ Add another signer" }).click();
    }

    await page.getByLabel(`Signer ${order} name`).fill(person.name);
    await page.getByLabel(`Signer ${order} email`).fill(person.email);

    if (person.phone) {
      await page.getByLabel(`Signer ${order} mobile`).fill(person.phone);
    }
  }
}

async function placeSignature(page: Page, signer: string, y: number) {
  await page
    .getByRole("button", { name: new RegExp(`${signer} \\d+ fields? placed`) })
    .click();
  await page
    .getByRole("button", { exact: true, name: "Signature" })
    .first()
    .click();

  const target = page.getByLabel("Place Signature on page 1");
  const box = (await target.boundingBox())!;

  await target.click({ position: { x: box.width * 0.3, y: box.height * y } });
  await expect(page.getByRole("status")).toHaveText("Saved");
}

async function reviewAndSend(page: Page) {
  await page.getByRole("button", { name: "Next →" }).click();
  await expect(page).toHaveURL(/\/review$/);
  await page.getByRole("button", { name: "Send envelope" }).click();

  const confirmation = page.getByRole("dialog", {
    name: "Send this envelope?",
  });

  await confirmation.getByRole("checkbox").check();
  await confirmation.getByRole("button", { name: "Send now" }).click();
  await expect(page).toHaveURL(/\/envelopes\/[^/]+$/);
}

/** Opens a signing link in a fresh browser and signs the one field. */
async function signThrough(browser: Browser, link: string) {
  const context = await browser.newContext({
    viewport: { height: 900, width: 1440 },
  });
  const signerPage = await context.newPage();

  await signerPage.goto(link);

  const consent = signerPage.getByRole("dialog", { name: "Before you sign" });

  await consent
    .getByRole("checkbox", {
      name: "I agree to use electronic records and signatures",
    })
    .check();
  await consent.getByRole("button", { name: "Agree and continue" }).click();
  await expect(consent).toBeHidden();
  await signerPage
    .getByRole("button", { exact: true, name: "Signature" })
    .click();
  await signerPage
    .getByRole("dialog", { name: "Add your signature" })
    .getByRole("button", { name: "Apply signature" })
    .click();
  await signerPage.getByRole("button", { name: "Finish" }).click();
  await signerPage
    .getByRole("dialog", { name: "Finish signing?" })
    .getByRole("button", { name: "Finish signing" })
    .click();
  await expect(signerPage).toHaveURL(/\/sign\/[^/]+\/done/);
  await context.close();
}

async function expectLinkState(
  browser: Browser,
  link: string,
  state: "expired" | "opens",
) {
  const context = await browser.newContext();
  const page = await context.newPage();

  await page.goto(link);

  if (state === "opens") {
    await expect(
      page.getByRole("dialog", { name: /^Before you (sign|approve)$/ }),
    ).toBeVisible();
  } else {
    await expect(page.getByText("This link has expired")).toBeVisible();
  }

  await context.close();
}

test("the mobile number is checked, kept, and the texted link opens the document", async ({
  browser,
  page,
}, testInfo) => {
  const molly = { email: "molly.mobile@example.com", name: "Molly Mobile" };

  await startEnvelope(
    page,
    "Texted lease",
    await writeSamplePdf(testInfo.outputPath("texted.pdf")),
    [molly],
  );

  const mobile = page.getByLabel("Signer 1 mobile");
  const next = page.getByRole("button", { name: "Next →" });

  await test.step("a number without its country code is refused", async () => {
    for (const bad of ["555 010 4477", "+1 555", "+1 555 OI0 4477"]) {
      await mobile.fill(bad);
      await expect(mobile).toHaveAttribute("aria-invalid", "true");
      await expect(
        page.getByText("Enter the mobile number with its country code"),
      ).toBeVisible();
      await expect(next).toBeDisabled();
    }
  });

  await mobile.fill("+1 (555) 010-4477");
  await expect(mobile).not.toHaveAttribute("aria-invalid", "true");
  await page.screenshot({
    fullPage: true,
    path: testInfo.outputPath("signers-desktop.png"),
  });
  await expect(next).toBeEnabled();
  await next.click();
  await expect(page).toHaveURL(/\/prepare$/);

  await test.step("the number is kept, in international form, going back", async () => {
    await page.getByRole("link", { exact: true, name: "Back" }).click();
    await expect(page).toHaveURL(/\/signers$/);
    await expect(page.getByLabel("Signer 1 mobile")).toHaveValue(
      "+15550104477",
    );
    await page.getByRole("button", { name: "Next →" }).click();
    await expect(page).toHaveURL(/\/prepare$/);
  });

  await placeSignature(page, molly.name, 0.3);
  await reviewAndSend(page);

  const [text] = await waitForTexts("+15550104477", 1);

  expect(text).toMatch(
    / sent you "Texted lease" to sign: \S+ Reply STOP to opt out\.$/,
  );
  await expect(
    page.getByText("Text message accepted for delivery to •••4477"),
  ).toBeVisible();
  await page.screenshot({
    fullPage: true,
    path: testInfo.outputPath("envelope-timeline.png"),
  });

  await test.step("the email and the text carry the same link", async () => {
    const email = await waitForEmail({
      template: "signing_invitation",
      to: molly.email,
    });

    expect(linkIn(text!)).toBe(extractLink(email.text, "/sign/"));
  });

  await expectLinkState(browser, linkIn(text!), "opens");
});

test("texts follow the signing order and go only to signers with a number", async ({
  browser,
  page,
}, testInfo) => {
  const alex = {
    email: "alex.order@example.com",
    name: "Alex Order",
    phone: "+44 20 7946 0101",
  };
  const blair = { email: "blair.order@example.com", name: "Blair Order" };
  const casey = {
    email: "casey.order@example.com",
    name: "Casey Order",
    phone: "+1 555 010 0303",
  };

  await startEnvelope(
    page,
    "Texts in order",
    await writeSamplePdf(testInfo.outputPath("order.pdf")),
    [alex, blair, casey],
  );
  // Alex and Blair sign at the same time; Casey after them.
  await page
    .getByRole("checkbox", { name: "Sign at the same time as Signer 1" })
    .check();
  await page.getByRole("button", { name: "Next →" }).click();
  await expect(page).toHaveURL(/\/prepare$/);
  await placeSignature(page, alex.name, 0.2);
  await placeSignature(page, blair.name, 0.4);
  await placeSignature(page, casey.name, 0.6);
  await reviewAndSend(page);

  const [alexText] = await waitForTexts("+442079460101", 1);

  await test.step("only the first step is texted, and Blair only emailed", async () => {
    expect(await readTexts("+15550100303")).toEqual([]);
    await waitForEmail({ template: "signing_invitation", to: blair.email });
    await expect(page.getByText(/Text message accepted/)).toHaveCount(1);
  });

  await signThrough(browser, linkIn(alexText!));
  expect(await readTexts("+15550100303")).toEqual([]);

  await signThrough(
    browser,
    extractLink(
      (await waitForEmail({ template: "signing_invitation", to: blair.email }))
        .text,
      "/sign/",
    ),
  );

  await test.step("Casey is texted when their turn comes, and signs from the text", async () => {
    const [caseyText] = await waitForTexts("+15550100303", 1);

    expect(caseyText).toContain('"Texts in order" to sign');
    await signThrough(browser, linkIn(caseyText!));
  });

  await page.reload();
  await expect(page.getByText(/Text message accepted/)).toHaveCount(2);
  await expect(
    page.getByText("Text message accepted for delivery to •••0303"),
  ).toBeVisible();
});

test("a reminder and a correction text the new link, and the old one stops working", async ({
  browser,
  page,
}, testInfo) => {
  const robin = {
    email: "robin.remind@example.com",
    name: "Robin Remind",
    phone: "+1 555 010 0505",
  };
  const to = "+15550100505";

  await startEnvelope(
    page,
    "Remind by text",
    await writeSamplePdf(testInfo.outputPath("remind.pdf")),
    [robin],
  );
  await page.getByRole("button", { name: "Next →" }).click();
  await expect(page).toHaveURL(/\/prepare$/);
  await placeSignature(page, robin.name, 0.3);
  await reviewAndSend(page);

  const [invitation] = await waitForTexts(to, 1);

  await test.step("Send reminder texts a new link", async () => {
    await page.getByRole("button", { name: "Send reminder" }).click();

    const texts = await waitForTexts(to, 2);

    expect(texts[1]).toMatch(
      /^Reminder: "Remind by text" from .+ is waiting for you to sign: /,
    );
    expect(linkIn(texts[1]!)).not.toBe(linkIn(invitation!));
    await expectLinkState(browser, linkIn(invitation!), "expired");
    await expectLinkState(browser, linkIn(texts[1]!), "opens");
  });

  await test.step("correcting the signer's name texts another new link", async () => {
    await page.getByRole("button", { exact: true, name: "Change" }).click();

    const dialog = page.getByRole("dialog", { name: "Correct this signer" });

    await dialog.getByLabel("Name").fill("Robin Reminded");
    await dialog.getByRole("button", { name: "Save" }).click();
    await expect(dialog).toBeHidden();

    const texts = await waitForTexts(to, 3);

    expect(texts[2]).toContain('"Remind by text" to sign');
    await expectLinkState(browser, linkIn(texts[1]!), "expired");
    await signThrough(browser, linkIn(texts[2]!));
  });

  await page.reload();
  await expect(
    page.getByText("Text message accepted for delivery to •••0505"),
  ).toHaveCount(3);
});

test("an approver's text asks them to approve, and a removed number gets no text", async ({
  page,
}, testInfo) => {
  const avery = {
    email: "avery.approve@example.com",
    name: "Avery Approve",
    phone: "+1 555 010 0707",
  };
  const dana = {
    email: "dana.dropped@example.com",
    name: "Dana Dropped",
    phone: "+1 555 010 0808",
  };

  await startEnvelope(
    page,
    "Approve by text",
    await writeSamplePdf(testInfo.outputPath("approve.pdf")),
    [avery, dana],
  );
  await page.getByLabel("Signer 1 role").selectOption("approver");
  await page.getByRole("button", { name: "Next →" }).click();
  await expect(page).toHaveURL(/\/prepare$/);

  await test.step("removing Dana's number saves it as removed", async () => {
    await page.getByRole("link", { exact: true, name: "Back" }).click();
    await expect(page).toHaveURL(/\/signers$/);
    await expect(page.getByLabel("Signer 2 mobile")).toHaveValue(
      "+15550100808",
    );
    await page.getByLabel("Signer 2 mobile").fill("");
    await page.getByRole("button", { name: "Next →" }).click();
    await expect(page).toHaveURL(/\/prepare$/);
    await page.getByRole("link", { exact: true, name: "Back" }).click();
    await expect(page.getByLabel("Signer 2 mobile")).toHaveValue("");
    await expect(page.getByLabel("Signer 1 mobile")).toHaveValue(
      "+15550100707",
    );
    await page.getByRole("button", { name: "Next →" }).click();
    await expect(page).toHaveURL(/\/prepare$/);
  });

  await placeSignature(page, dana.name, 0.3);
  await reviewAndSend(page);

  const [text] = await waitForTexts("+15550100707", 1);

  expect(text).toContain('"Approve by text" to approve: ');
  expect(await readTexts("+15550100808")).toEqual([]);
});

test("on a phone-sized screen the mobile field and its error stay on screen", async ({
  page,
}, testInfo) => {
  await page.setViewportSize({ height: 844, width: 390 });
  await startEnvelope(
    page,
    "Small screen",
    await writeSamplePdf(testInfo.outputPath("small.pdf")),
    [{ email: "sam.small@example.com", name: "Sam Small" }],
  );

  const mobile = page.getByLabel("Signer 1 mobile");

  await mobile.fill("12345");
  await expect(
    page.getByText("Enter the mobile number with its country code"),
  ).toBeVisible();

  const box = (await mobile.boundingBox())!;

  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(390);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({
    fullPage: true,
    path: testInfo.outputPath("signers-mobile-390.png"),
  });
});
