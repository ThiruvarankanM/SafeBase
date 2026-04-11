import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SafeBase — Approval Dashboard",
  description: "Database query approval and audit dashboard",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="bg-gray-950 text-gray-100 min-h-screen font-mono">{children}</body>
    </html>
  );
}
