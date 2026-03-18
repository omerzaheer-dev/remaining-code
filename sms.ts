import Twilio from "twilio";

declare const process: { env: Record<string, string | undefined> };

export type OtpPurpose = "verification" | "reset-password";

function getTwilioConfig() {
  const accountSid = process.env.TWILIO_ACCOUNT_SID;
  const authToken = process.env.TWILIO_AUTH_TOKEN;
  const fromPhone = process.env.TWILIO_FROM_PHONE;

  if (!accountSid || !authToken || !fromPhone) {
    return null;
  }

  return {
    accountSid,
    authToken,
    fromPhone,
  };
}

function getSmsText(otp: string, purpose: OtpPurpose): string {
  const action = purpose === "verification" ? "verify your account" : "reset your password";
  return `Your OTP is ${otp}. Use it to ${action}. It expires in 10 minutes.`;
}

export async function sendOtpSms(to: string, otp: string, purpose: OtpPurpose): Promise<void> {
  const config = getTwilioConfig();
  if (!config) {
    throw new Error(
      "Twilio is not configured. Set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_PHONE."
    );
  }

  const client = Twilio(config.accountSid, config.authToken);
  await client.messages.create({
    from: config.fromPhone,
    to,
    body: getSmsText(otp, purpose),
  });
}
