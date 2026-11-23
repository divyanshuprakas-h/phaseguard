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
      `https://generativelanguage.googleapis.com/v1beta/models/${cleanModel}:generateContent?key=${encodeURIComponent(
        apiKey
      )}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents: [{ role: "user", parts: [{ text: userPrompt }] }],
          generationConfig: {
            temperature: 0.1,
            responseMimeType: "application/json",
          },
        }),
        signal: controller.signal,
      }
    );

    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      return {
        ok: false,
        provider: "Google Gemini",
        model: cleanModel,
        error: `HTTP ${res.status}: ${errText.slice(0, 180)}`,
      };
    }

    const payload = (await res.json()) as {
      candidates?: Array<{
        content?: { parts?: Array<{ text?: string }> };
      }>;
    };
    const text = payload.candidates?.[0]?.content?.parts?.[0]?.text ?? "";
    const parsed = extractJsonObject<Record<string, unknown>>(text);
    if (!parsed) {
      return {
        ok: false,
        provider: "Google Gemini",
        model: cleanModel,
        error: "Non-JSON response from Gemini",
      };
    }
    return { ok: true, provider: "Google Gemini", model: cleanModel, data: parsed };
  } catch (err) {
    return {
      ok: false,
      provider: "Google Gemini",
      model,
      error: err instanceof Error ? err.message : "Gemini call failed",
    };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Invokes an independent AI model across Neon AI Gateway, OpenAI, Anthropic, or Gemini.
 * Returns structured error reasons when credentials/credits are unavailable so callers
 * can fall back deterministically without hiding gateway status.
 */
export async function invokeSecurityModel(
  opts: LlmCallOptions
): Promise<LlmCallResult<Record<string, unknown>>> {
  const openaiKey = process.env.OPENAI_API_KEY?.trim();
  const anthropicKey = process.env.ANTHROPIC_API_KEY?.trim();
  const geminiKey = process.env.GEMINI_API_KEY?.trim();
  const neonGatewayUrl = process.env.NEON_AI_GATEWAY_BASE_URL?.trim();
  const neonGatewayToken = process.env.NEON_AI_GATEWAY_TOKEN?.trim();

  const errors: string[] = [];
  const preferred = opts.preferredModel.trim().toLowerCase();

  const tryOpenAi = async (model: string) => {
    if (!openaiKey) return null;
    const r = await callOpenAiCompatible(
      "https://api.openai.com/v1",
      openaiKey,
      model,
      opts.systemPrompt,
      opts.userPrompt,
      "OpenAI"
    );
    if (!r.ok) errors.push(`OpenAI: ${r.error}`);
    return r.ok ? r : null;
  };

  const tryAnthropic = async (model: string) => {
    if (!anthropicKey) return null;
    const r = await callAnthropic(
      anthropicKey,
      model,
      opts.systemPrompt,
      opts.userPrompt
    );
    if (!r.ok) errors.push(`Anthropic: ${r.error}`);
    return r.ok ? r : null;
  };

  const tryGemini = async (model: string) => {
    if (!geminiKey) return null;
    const r = await callGemini(
      geminiKey,
      model,
      opts.systemPrompt,
      opts.userPrompt
    );
    if (!r.ok) errors.push(`Gemini: ${r.error}`);
    return r.ok ? r : null;
  };

  // Honor explicit model family preference first when its direct key is configured
  if (preferred.startsWith("claude")) {
    const r = await tryAnthropic(opts.preferredModel);
    if (r) return r;
  } else if (preferred.startsWith("gemini")) {
    const r = await tryGemini(opts.preferredModel);
    if (r) return r;
  } else if (
    preferred.startsWith("gpt") ||
    preferred.startsWith("o1") ||
    preferred.startsWith("o3") ||
    preferred.startsWith("o4")
  ) {
    const r = await tryOpenAi(opts.preferredModel);
    if (r) return r;
  }

  // Fallback across independent provider families for Model A vs Model B
  if (opts.role === "model_a") {
    const r1 = await tryOpenAi("gpt-4o-mini");
    if (r1) return r1;
    const r2 = await tryGemini("gemini-2.5-flash");
    if (r2) return r2;
    const r3 = await tryAnthropic("claude-sonnet-4-6");
    if (r3) return r3;
  } else {
    const r1 = await tryAnthropic("claude-sonnet-4-6");
    if (r1) return r1;
    const r2 = await tryGemini("gemini-2.5-flash");
    if (r2) return r2;
    const r3 = await tryOpenAi("gpt-4o");
    if (r3) return r3;
  }

  // Try Neon AI Gateway (supports OpenAI, Anthropic, and Gemini models on one token)
  if (neonGatewayUrl && neonGatewayToken) {
    const gatewayModel =
      opts.role === "model_a"
        ? opts.preferredModel || "gpt-5-mini"
        : opts.preferredModel || "claude-sonnet-4-6";
    const r = await callOpenAiCompatible(
      `${neonGatewayUrl.replace(/\/$/, "")}/v1`,
      neonGatewayToken,
      gatewayModel,
      opts.systemPrompt,
      opts.userPrompt,
      "Neon AI Gateway"
    );
    if (r.ok) return r;
    errors.push(`Neon AI Gateway: ${r.error}`);
  }

  return {
    ok: false,
    provider: "Deterministic Security Engine",
    model:
      opts.role === "model_a"
        ? `${opts.preferredModel} (local fallback)`
        : `${opts.preferredModel} (local audit fallback)`,
    error:
      errors.length > 0
        ? errors.join(" | ")
        : "No external LLM API keys or AI Gateway credits active",
  };
}
