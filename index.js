require("dotenv").config();

const { sendOTP, verifyOTP } = require("./snsClient");

(async () => {
  const phoneNumber = process.env.TEST_PHONE_NUMBER; // e.g. "+919876543210"

  if (!phoneNumber) {
    console.error("Set TEST_PHONE_NUMBER in your .env file and try again.");
    process.exit(1);
  }

  try {
    // 1. Send OTP
    const { messageId } = await sendOTP(phoneNumber);
    console.log(`OTP dispatched. SNS MessageId: ${messageId}`);

    const userInput = "123456";

    // 3. Verify OTP
    const result = verifyOTP(phoneNumber, userInput);
    if (result.valid) {
      console.log("✅  OTP verified successfully.");
    } else {
      console.log(`❌  Verification failed: ${result.reason}`);
    }
  } catch (err) {
    console.error("Error:", err.message);
    process.exit(1);
  }
})();
