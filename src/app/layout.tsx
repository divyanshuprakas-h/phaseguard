import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
});

export const metadata: Metadata = {
  title: "PhaseGuard — Autonomous BEC & Vendor Impersonation Defense",
  description:
    "Enterprise 4-phase AI email security platform with deterministic entity disambiguation, cross-model reflection, n8n automation, Neon Postgres, and Slack alerts.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable}`}>
      <body className="min-h-screen bg-[#f8f9fb] text-[#111827] antialiased">
        {children}
      </body>
    </html>
  );
}
