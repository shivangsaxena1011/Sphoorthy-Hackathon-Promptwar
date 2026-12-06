import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ScamShield AI — Digital Scam Detection, Explanation & Prevention",
  description:
    "Unified AI-powered digital scam detection, explainable risk assessment, and incident prevention platform.",
  icons: {
    icon: "/logo.png",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#060913] text-slate-200 antialiased">
        {children}
      </body>
    </html>
  );
}
