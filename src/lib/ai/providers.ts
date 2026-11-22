export interface LlmCallOptions {
  systemPrompt: string;
  userPrompt: string;
  preferredModel: string;
  role: "model_a" | "model_b";
}

export interface LlmCallResult<T> {
  ok: boolean;
  provider: string;
  model: string;
  data?: T;
  error?: string;
}

function extractJsonObject<T>(raw: string): T | null {
  const cleaned = raw
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/```$/i, "")
    .trim();
  try {
    return JSON.parse(cleaned) as T;
  } catch {
    const start = cleaned.indexOf("{");
    const end = cleaned.lastIndexOf("}");
    if (start !== -1 && end > start) {
      try {
        return JSON.parse(cleaned.slice(start, end + 1)) as T;
      } catch {
        return null;
      }
    }
    return null;
  }
}

async function callOpenAiCompatible(
  baseUrl: string,
  apiKey: string,
  model: string,
  systemPrompt: string,
  userPrompt: string,
  providerLabel: string
): Promise<LlmCallResult<Record<string, unknown>>> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 14000);
  try {
    const res = await fetch(`${baseUrl.replace(/\/$/, "")}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        temperature: 0.1,
        response_format: { type: "json_object" },
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: userPrompt },
        ],
      }),
      signal: controller.signal,
    });

    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      return {
        ok: false,
        provider: providerLabel,
        model,
        error: `HTTP ${res.status}: ${errText.slice(0, 180)}`,
      };
    }

    const payload = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const content = payload.choices?.[0]?.message?.content ?? "";
    const parsed = extractJsonObject<Record<string, unknown>>(content);
    if (!parsed) {
      return {
        ok: false,
        provider: providerLabel,
        model,
        error: "Non-JSON response from model",
      };
    }
    return { ok: true, provider: providerLabel, model, data: parsed };
  } catch (err) {
    return {
      ok: false,
      provider: providerLabel,
      model,
      error: err instanceof Error ? err.message : "Request failed",
    };
  } finally {
    clearTimeout(timeout);
  }
}

async function callAnthropic(
  apiKey: string,
  model: string,
  systemPrompt: string,
  userPrompt: string
): Promise<LlmCallResult<Record<string, unknown>>> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 14000);
  try {
    const res = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model,
        max_tokens: 1024,
        temperature: 0.1,
        system: `${systemPrompt}\nRespond ONLY with a single valid JSON object.`,
        messages: [{ role: "user", content: userPrompt }],
      }),
      signal: controller.signal,
    });

    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      return {
        ok: false,
        provider: "Anthropic",
        model,
        error: `HTTP ${res.status}: ${errText.slice(0, 180)}`,
      };
    }

    const payload = (await res.json()) as {
      content?: Array<{ type: string; text?: string }>;
    };
    const text = payload.content?.find((c) => c.type === "text")?.text ?? "";
    const parsed = extractJsonObject<Record<string, unknown>>(text);
    if (!parsed) {
      return {
        ok: false,
        provider: "Anthropic",
        model,
        error: "Non-JSON response from Anthropic",
      };
    }
    return { ok: true, provider: "Anthropic", model, data: parsed };
  } catch (err) {
    return {
      ok: false,
      provider: "Anthropic",
      model,
      error: err instanceof Error ? err.message : "Anthropic call failed",
    };
  } finally {
    clearTimeout(timeout);
  }
}

async function callGemini(
  apiKey: string,
  model: string,
  systemPrompt: string,
  userPrompt: string
): Promise<LlmCallResult<Record<string, unknown>>> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 14000);
  try {
    const cleanModel = model.startsWith("gemini") ? model : "gemini-2.5-flash";
    const res = await fetch(
