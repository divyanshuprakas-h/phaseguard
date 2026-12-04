import { register } from "node:module";
import { pathToFileURL } from "node:url";

const loaderCode = `
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = ${JSON.stringify(process.cwd())};

export async function resolve(specifier, context, nextResolve) {
  let target = specifier;
  if (specifier.startsWith("@/")) {
    const candidate = path.join(ROOT, "src", specifier.slice(2));
    if (!fs.existsSync(candidate) && fs.existsSync(candidate + ".ts")) {
      target = pathToFileURL(candidate + ".ts").href;
    } else if (!fs.existsSync(candidate) && fs.existsSync(path.join(candidate, "index.ts"))) {
      target = pathToFileURL(path.join(candidate, "index.ts")).href;
    } else {
      target = pathToFileURL(candidate).href;
    }
  } else if (
    (specifier.startsWith("./") || specifier.startsWith("../")) &&
    context.parentURL &&
    context.parentURL.startsWith("file:")
  ) {
    const parentDir = path.dirname(fileURLToPath(context.parentURL));
    const candidate = path.resolve(parentDir, specifier);
    if (!fs.existsSync(candidate) && fs.existsSync(candidate + ".ts")) {
      target = pathToFileURL(candidate + ".ts").href;
    } else if (!fs.existsSync(candidate) && fs.existsSync(path.join(candidate, "index.ts"))) {
      target = pathToFileURL(path.join(candidate, "index.ts")).href;
    }
  } else if (specifier === "next/server" || specifier === "next/headers") {
    // Allow Next.js internal subpath resolution if needed
    try {
      return await nextResolve(specifier, context);
    } catch {
      return await nextResolve(specifier + ".js", context);
    }
  }
  return nextResolve(target, context);
}
`;

register(`data:text/javascript,${encodeURIComponent(loaderCode)}`, pathToFileURL("./"));
