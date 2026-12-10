import { describe, expect, it } from "vitest";
import { formatUsageDataSummary, isPercentTier } from "@/utils/usageDisplay";

const labels = {
  invalid: "Invalid",
  remaining: "Remaining:",
  used: "Used:",
};

describe("formatUsageDataSummary", () => {
  it("formats used percentage when remaining is omitted", () => {
    expect(
      formatUsageDataSummary(
        {
          planName: "Coco OpenRouter",
          used: 55,
          total: 100,
          unit: "%",
        },
        labels,
      ),
    ).toBe("[Coco OpenRouter] Used: 55%");
  });

  it("formats remaining when present", () => {
    expect(
      formatUsageDataSummary(
        {
          planName: "Balance",
          remaining: 12.5,
          unit: "USD",
        },
        labels,
      ),
    ).toBe("[Balance] Remaining: 12.50 USD");
  });

  it("formats invalid results without requiring quota fields", () => {
    expect(
      formatUsageDataSummary(
        {
          isValid: false,
          invalidMessage: "Unauthorized",
        },
        labels,
      ),
    ).toBe("Unauthorized");
  });
});

describe("isPercentTier", () => {
  it("accepts percent tiers whose total is 100 or omitted", () => {
    expect(
      isPercentTier({ planName: "5h", used: 20, total: 100, unit: "%" }),
    ).toBe(true);
    expect(isPercentTier({ planName: "5h", used: 20, unit: "%" })).toBe(true);
  });

  it("rejects balances and percent values of another total", () => {
    expect(isPercentTier({ planName: "余额", remaining: 7, unit: "USD" })).toBe(
      false,
    );
    expect(
      isPercentTier({ planName: "套餐", used: 20, total: 50, unit: "%" }),
    ).toBe(false);
  });
});
