export const NANO_BANANA_21 = "gemini-nano-banana-2.1";
export const NANO_BANANA_3 = "gemini-nano-banana-3";

export function parseAssistantImageOptions(value) {
  if (value === undefined) return undefined;
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const { model, size = "1K", transparent = false } = value;
  if (model === NANO_BANANA_21 && size === "1K" && transparent === false) {
    return { model, size, transparent };
  }
  if (model === NANO_BANANA_3 && (size === "1K" || size === "2K") && typeof transparent === "boolean") {
    return { model, size, transparent };
  }
  return null;
}

export function imageModelName(model) {
  if (model === NANO_BANANA_3) return "Nano Banana 3";
  if (model === NANO_BANANA_21) return "Nano Banana 2.1";
  return "GPT Image";
}
