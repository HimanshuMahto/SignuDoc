import { randomUUID } from "node:crypto";
import { mkdir, rename, writeFile } from "node:fs/promises";
import path from "node:path";

import { readEnv, type EnvSource } from "../utils/env.ts";
import { CAPTURED_MESSAGE_ID_PREFIX } from "./captured-email.ts";
import { isCaptureEmailDriverAllowed } from "./email.ts";

// Text messages are an extra way to hand a signer their link, next to the
// email. An install without SMS_DRIVER sends none and works as before.
//
// - twilio: TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_FROM (a number
//   such as +15551234567, or a Messaging Service SID starting with MG).
// - capture: development and tests. Each text is written as a JSON file to
//   SMS_CAPTURE_DIR (.data/sms-outbox), like EMAIL_DRIVER=capture.

/** A text the provider refused, with its error code (Twilio's, say 21610). */
export class SmsSendError extends Error {
  readonly code: string;

  constructor(message: string, code: string) {
    super(message);
    this.name = "SmsSendError";
    this.code = code;
  }
}

export interface SmsService {
  send(to: string, body: string): Promise<{ messageId: string }>;
}

const DEFAULT_CAPTURE_DIR = ".data/sms-outbox";
const TWILIO_KEYS = [
  "TWILIO_ACCOUNT_SID",
  "TWILIO_AUTH_TOKEN",
  "TWILIO_FROM",
] as const;

/** The SMS service the install is set up for, or null when it has none. */
export function createSmsService(
  env: EnvSource = process.env,
  fetchImpl: typeof fetch = fetch,
): SmsService | null {
  const driver = readEnv(env, "SMS_DRIVER")?.toLowerCase();

  if (!driver) {
    return null;
  }

  if (driver === "capture") {
    if (!isCaptureEmailDriverAllowed(env)) {
      throw new Error(
        "SMS_DRIVER=capture drops every text and cannot be used in production.",
      );
    }

    return createCaptureSmsService(env);
  }

  if (driver === "twilio") {
    const missing = TWILIO_KEYS.filter((key) => !readEnv(env, key));

    if (missing.length > 0) {
      throw new Error(`SMS_DRIVER=twilio needs ${missing.join(", ")}.`);
    }

    return createTwilioSmsService(
      readEnv(env, "TWILIO_ACCOUNT_SID")!,
      readEnv(env, "TWILIO_AUTH_TOKEN")!,
      readEnv(env, "TWILIO_FROM")!,
      fetchImpl,
    );
  }

  throw new Error(`Unknown SMS_DRIVER "${driver}". Use "twilio" or "capture".`);
}

/** Whether signers can be sent texts, so the mobile number is worth asking. */
export function canSendText(env: EnvSource = process.env): boolean {
  try {
    return createSmsService(env) !== null;
  } catch {
    return false;
  }
}

function createTwilioSmsService(
  accountSid: string,
  authToken: string,
  from: string,
  fetchImpl: typeof fetch,
): SmsService {
  const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(accountSid)}/Messages.json`;
  const authorization = `Basic ${Buffer.from(`${accountSid}:${authToken}`).toString("base64")}`;

  return {
    async send(to, body) {
      const form = new URLSearchParams({ Body: body, To: to });

      form.set(from.startsWith("MG") ? "MessagingServiceSid" : "From", from);

      const response = await fetchImpl(url, {
        body: form,
        headers: { Authorization: authorization },
        method: "POST",
        signal: AbortSignal.timeout(15_000),
      });
      const payload = (await response.json().catch(() => null)) as {
        code?: number;
        message?: string;
        sid?: string;
      } | null;

      if (!response.ok || !payload?.sid) {
        // 21610: the number replied STOP, so Twilio refuses to text it.
        const code = String(payload?.code ?? response.status);

        throw new SmsSendError(
          `Twilio refused the text (${code}): ${payload?.message ?? response.statusText}`,
          code,
        );
      }

      return { messageId: payload.sid };
    },
  };
}

function createCaptureSmsService(env: EnvSource): SmsService {
  const captureDir = path.resolve(
    /*turbopackIgnore: true*/ env.SMS_CAPTURE_DIR?.trim() ||
      DEFAULT_CAPTURE_DIR,
  );

  return {
    async send(to, body) {
      const messageId = `${CAPTURED_MESSAGE_ID_PREFIX}${randomUUID()}`;
      const filePath = path.join(
        /*turbopackIgnore: true*/ captureDir,
        `${String(Date.now())}-${messageId}.json`,
      );

      // Renamed into place, so a reader never sees a half-written file.
      await mkdir(captureDir, { recursive: true });
      await writeFile(
        `${filePath}.tmp`,
        JSON.stringify(
          { body, capturedAt: new Date().toISOString(), messageId, to },
          null,
          2,
        ),
      );
      await rename(`${filePath}.tmp`, filePath);
      console.info(`[sms:capture] to ${to} -> ${filePath}`);

      return { messageId };
    },
  };
}
