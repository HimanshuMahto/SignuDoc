import { type DbExecutor, getDb, queryOne } from "./db/connection.ts";
import { recordAuditEvent } from "./services/audit.ts";
import { createSmsService, type SmsService } from "./services/sms.ts";

export type SigningTextInput = {
  envelopeId: string;
  envelopeTitle: string;
  kind: "invitation" | "reminder";
  role?: "approver" | "signer";
  senderName: string;
  signerId: string;
  signingUrl: string;
};

const MAX_TITLE_LENGTH = 60;

export function buildSigningText(input: SigningTextInput): string {
  const title =
    input.envelopeTitle.length > MAX_TITLE_LENGTH
      ? `${input.envelopeTitle.slice(0, MAX_TITLE_LENGTH - 1)}…`
      : input.envelopeTitle;
  const action = input.role === "approver" ? "approve" : "sign";

  return input.kind === "reminder"
    ? `Reminder: "${title}" from ${input.senderName} is waiting for you to ${action}: ${input.signingUrl}`
    : `${input.senderName} sent you "${title}" to ${action}: ${input.signingUrl} Reply STOP to opt out.`;
}

/** The last four digits only, for the audit trail and the certificate. */
export function maskPhone(phone: string): string {
  return `•••${phone.slice(-4)}`;
}

/**
 * Texts the signer the same link their email carries, when they have a
 * mobile number and the install can send texts. The email stays the
 * invitation of record, so a text that fails is logged and never undoes it.
 */
export async function textSigningLink(
  input: SigningTextInput,
  {
    database = getDb(),
    smsService,
  }: { database?: DbExecutor; smsService?: SmsService | null } = {},
): Promise<void> {
  try {
    const sms = smsService === undefined ? createSmsService() : smsService;

    if (!sms) {
      return;
    }

    const row = await queryOne<{ phone: string | null }>(
      database,
      `SELECT phone FROM signers WHERE id = $1`,
      [input.signerId],
    );

    if (!row?.phone) {
      return;
    }

    const { messageId } = await sms.send(row.phone, buildSigningText(input));

    await recordAuditEvent(
      {
        actorType: "system",
        envelopeId: input.envelopeId,
        event: "text_sent",
        metadata: {
          messageId,
          recipient: maskPhone(row.phone),
          signerId: input.signerId,
          template:
            input.kind === "reminder" ? "reminder" : "signing_invitation",
        },
      },
      database,
    );
  } catch (error) {
    console.error(
      `Texting the signing link for envelope ${input.envelopeId} failed:`,
      error,
    );
  }
}
