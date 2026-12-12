-- A signer's optional mobile number, in international form (+15551234567).
-- When the install has SMS_DRIVER set, the signing link is texted to it as
-- well as emailed, and each text is noted in the audit trail as text_sent.

alter table public.signers
  add column if not exists phone text
    check (phone is null or phone ~ '^\+[1-9][0-9]{7,14}$');

alter table public.audit_events
  drop constraint if exists audit_events_event_check;

alter table public.audit_events
  add constraint audit_events_event_check
    check (event in (
      'created',
      'sent',
      'viewed',
      'consented',
      'verified',
      'verification_failed',
      'signed',
      'declined',
      'reminded_manual',
      'email_sent',
      'completed',
      'voided',
      'deadline_changed',
      'expired',
      'reminded_auto',
      'reauthentication_failed',
      'copied',
      'signer_corrected',
      'approved',
      'rejected',
      'text_sent'
    ));
