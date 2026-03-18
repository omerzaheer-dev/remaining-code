import nodemailer from "nodemailer";

declare const process: { env: Record<string, string | undefined> };

export type OtpPurpose = "verification" | "reset-password";

function getSmtpConfig() {
  const host = process.env.MAIL_HOST;
  const portRaw = process.env.MAIL_PORT;
  const user = process.env.MAIL_USER;
  const pass = process.env.MAIL_PASS;
  const from = process.env.MAIL_FROM || user;

  if (!host || !portRaw || !user || !pass || !from) {
    return null;
  }

  const port = Number(portRaw);
  if (!Number.isFinite(port) || port <= 0) {
    return null;
  }

  return {
    host,
    port,
    user,
    pass,
    from,
  };
}

function getOtpEmailTemplate(otp: string, purpose: OtpPurpose) {
  const title = purpose === "verification" ? "Verify Your Account" : "Reset Your Password";
  const subtitle =
    purpose === "verification"
      ? "Use this code to verify your account."
      : "Use this code to reset your password.";

  return `
    <div style="font-family: Arial, sans-serif; line-height: 1.5; color: #111;">
      <h2 style="margin: 0 0 10px 0;">${title}</h2>
      <p style="margin: 0 0 16px 0;">${subtitle}</p>
      <div style="font-size: 28px; letter-spacing: 8px; font-weight: 700; margin: 12px 0;">${otp}</div>
      <p style="margin: 16px 0 0 0; color: #555;">This code expires in 10 minutes.</p>
      <p style="margin: 8px 0 0 0; color: #555;">If you did not request this, please ignore this email.</p>
    </div>
  `;
}

export async function sendOtpEmail(to: string, otp: string, purpose: OtpPurpose): Promise<void> {
  const config = getSmtpConfig();
  if (!config) {
    throw new Error("SMTP is not configured. Set MAIL_HOST, MAIL_PORT, MAIL_USER, MAIL_PASS, MAIL_FROM.");
  }

  const transporter = nodemailer.createTransport({
    host: config.host,
    port: config.port,
    secure: config.port === 465,
    auth: {
      user: config.user,
      pass: config.pass,
    },
  });

  const subject = purpose === "verification" ? "Your verification OTP" : "Your password reset OTP";

  await transporter.sendMail({
    from: config.from,
    to,
    subject,
    html: getOtpEmailTemplate(otp, purpose),
  });
}
