export function MalachiteLogo({ className = "h-9 w-9" }: { className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      fill="none"
      className={className}
      aria-label="Malachite OS"
    >
      <defs>
        <linearGradient id="mlcBgUI" x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#34d399" />
          <stop offset="48%" stopColor="#10b981" />
          <stop offset="100%" stopColor="#065f46" />
        </linearGradient>
        <linearGradient id="mlcFacetLUI" x1="12" y1="10" x2="32" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#6ee7b7" stopOpacity="0.95" />
          <stop offset="100%" stopColor="#047857" stopOpacity="0.95" />
        </linearGradient>
        <linearGradient id="mlcFacetRUI" x1="52" y1="10" x2="32" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.9" />
          <stop offset="100%" stopColor="#022c22" stopOpacity="0.98" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="16" fill="#020617" stroke="url(#mlcBgUI)" strokeWidth="2.5" />
      <polygon points="32,8 52,20 48,44 32,56 16,44 12,20" fill="url(#mlcBgUI)" />
      <polygon points="32,8 12,20 16,44 32,33" fill="url(#mlcFacetLUI)" />
      <polygon points="32,8 52,20 48,44 32,33" fill="url(#mlcFacetRUI)" />
      <polygon
        points="32,17 42,24 39,38 32,44 25,38 22,24"
        fill="#022c22"
        fillOpacity="0.72"
        stroke="#6ee7b7"
        strokeWidth="1.4"
      />
      <path d="M25 32 L32 23 L39 32 L32 38 Z" fill="#34d399" />
      <circle cx="32" cy="31" r="2.6" fill="#ecfdf5" />
    </svg>
  );
}
