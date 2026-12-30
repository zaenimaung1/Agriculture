interface GoogleIconProps {
  className?: string;
}

export function GoogleIcon({ className }: GoogleIconProps) {
  return (
    <svg
      className={className}
      viewBox="0 0 48 48"
      aria-hidden="true"
      focusable="false"
    >
      <path fill="#4285F4" d="M48 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h13.47c-.6 2.96-2.27 5.48-4.73 7.16l7.64 5.93C44.83 37.86 48 31.7 48 24.55z" />
      <path fill="#34A853" d="M24 48c6.48 0 11.93-2.15 15.91-5.85l-7.64-5.93c-2.15 1.45-4.9 2.3-8.27 2.3-6.35 0-11.73-4.28-13.65-10.02l-7.9 6.1C6.39 42.07 14.57 48 24 48z" />
      <path fill="#FBBC05" d="M10.35 28.5c-.48-1.45-.76-2.99-.76-4.5s.28-3.05.76-4.5l-7.9-6.1C.89 16.38 0 20.1 0 24s.89 7.62 2.45 10.6l7.9-6.1z" />
      <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.57 0 6.39 5.93 2.45 13.4l7.9 6.1C12.27 13.78 17.65 9.5 24 9.5z" />
    </svg>
  );
}
