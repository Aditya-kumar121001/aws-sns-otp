const { SNSClient, PublishCommand } = require("@aws-sdk/client-sns");
const crypto = require("crypto");

// Client setup
const snsClient = new SNSClient({
  region: process.env.AWS_REGION,
  credentials: {
    accessKeyId: process.env.AWS_ACCESS_KEY_ID,
    secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
  },
});

// In-memory OTP store  { phoneNumber: { otp, expiresAt } }
const otpStore = new Map();

const OTP_LENGTH = 6;           // digits
const OTP_EXPIRY_MS = 5 * 60 * 1000; // 5 minutes


/**
 * Generate a cryptographically random numeric OTP.
 * @param {number} length - Number of digits.
 * @returns {string}
 */

function generateOTP(length = OTP_LENGTH) {
  const max = Math.pow(10, length);
  const randomBytes = crypto.randomBytes(4);
  const randomNumber = randomBytes.readUInt32BE(0) % max;
  return randomNumber.toString().padStart(length, "0");
}

/**
 * Send an OTP to a phone number via AWS SNS SMS.
 *
 * @param {string} phoneNumber - E.164 format, e.g. "+919876543210"
 * @returns {Promise<{ success: boolean, messageId: string }>}
 */
async function sendOTP(phoneNumber) {
  if (!phoneNumber || !/^\+[1-9]\d{7,14}$/.test(phoneNumber)) {
    throw new Error(
      "Invalid phone number. Must be in E.164 format, e.g. +919876543210"
    );
  }

  const otp = generateOTP();
  const expiresAt = Date.now() + OTP_EXPIRY_MS;

  // Store OTP (overwrite any existing entry for this number)
  otpStore.set(phoneNumber, { otp, expiresAt });

  const message = `<#> ${otp} is your verification OTP for ChhattisgarhiPay. Valid for 5 minutes. Do not share it with anyone!`;

  const command = new PublishCommand({
    Message: message,
    PhoneNumber: phoneNumber,
    MessageAttributes: {
      "AWS.SNS.SMS.SMSType": {
        DataType: "String",
        StringValue: "Transactional", // ensures high-priority delivery
      },
      "AWS.SNS.SMS.SenderID": {
        DataType: "String",
        StringValue: process.env.SNS_SENDER_ID || "OTPService",
      },
    },
  });

  const response = await snsClient.send(command);
  console.log(`[SNS OTP] OTP sent to ${phoneNumber}. MessageId: ${response.MessageId}`);

  return { success: true, messageId: response.MessageId };
}

/**
 * Verify the OTP entered by the user.
 *
 * @param {string} phoneNumber - E.164 format phone number.
 * @param {string} userOTP     - OTP submitted by the user.
 * @returns {{ valid: boolean, reason?: string }}
*/

function verifyOTP(phoneNumber, userOTP) {
  const record = otpStore.get(phoneNumber);

  if (!record) {
    return { valid: false, reason: "No OTP found for this phone number." };
  }

  if (Date.now() > record.expiresAt) {
    otpStore.delete(phoneNumber); // clean up expired entry
    return { valid: false, reason: "OTP has expired. Please request a new one." };
  }

  // Constant-time comparison to prevent timing attacks
  const isMatch = crypto.timingSafeEqual(
    Buffer.from(record.otp),
    Buffer.from(userOTP)
  );

  if (isMatch) {
    otpStore.delete(phoneNumber); // invalidate after successful use
    return { valid: true };
  }

  return { valid: false, reason: "Invalid OTP." };
}

/**
 * Invalidate any existing OTP for a phone number (e.g. on logout / resend).
 *
 * @param {string} phoneNumber
 */
function invalidateOTP(phoneNumber) {
  otpStore.delete(phoneNumber);
}

module.exports = { sendOTP, verifyOTP, invalidateOTP };
