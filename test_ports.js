const nodemailer = require("nodemailer");
require("dotenv").config({ path: require("path").join(__dirname, ".env") });

const user = process.env.GMAIL_USER || process.env.SMTP_USER;
const pass = (process.env.GMAIL_APP_PASSWORD || process.env.SMTP_PASS || "").replace(/\s+/g, "");

async function testPort(port, secure) {
  console.log(`Testing smtp.gmail.com:${port} (secure: ${secure})...`);
  const transporter = nodemailer.createTransport({
    host: "smtp.gmail.com",
    port,
    secure,
    auth: { user, pass },
    connectionTimeout: 6000,
  });

  try {
    await transporter.verify();
    console.log(`Port ${port} (secure: ${secure}) VERIFIED successfully!`);
  } catch (err) {
    console.error(`Port ${port} failed:`, err.message);
  }
}

async function run() {
  await testPort(465, true);
  await testPort(587, false);
}

run();
