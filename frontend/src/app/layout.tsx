import type { Metadata } from "next";
import "./globals.css";
import { AppShell } from "@/components/AppShell";

export const metadata: Metadata = {
  title: "PromptShield — Enterprise LLM Security Gateway",
  description:
    "Shadow-AI Firewall, secret/PII redaction proxy, prompt injection defense, and tamper-evident audit ledger.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="font-sans antialiased bg-obsidian text-slate-100">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
