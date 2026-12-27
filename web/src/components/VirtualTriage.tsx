import { useRef, useState, type ReactNode } from "react";

/**
 * Lightweight zero-dependency windowed container for peak-density SOC triage
 * (4,000+ rows rendered with constant DOM node count inside a 16 ms frame budget).
 */
export default function VirtualTriage<T>({
  items,
  rowHeight = 44,
  height = 560,
  overscan = 8,
  getKey,
  renderRow,
}: {
  items: T[];
  rowHeight?: number;
  height?: number;
  overscan?: number;
  getKey: (item: T, index: number) => string | number;
  renderRow: (item: T, index: number) => ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);

  const totalHeight = items.length * rowHeight;
  const start = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const visibleCount = Math.ceil(height / rowHeight) + overscan * 2;
  const end = Math.min(items.length, start + visibleCount);
  const offsetY = start * rowHeight;

  return (
    <div
      ref={ref}
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
      className="overflow-y-auto overscroll-contain"
      style={{ maxHeight: height }}
      role="list"
    >
      <div style={{ height: totalHeight, position: "relative" }}>
        <div style={{ transform: `translateY(${offsetY}px)` }}>
          {items.slice(start, end).map((item, i) => {
            const idx = start + i;
            return (
              <div
                key={getKey(item, idx)}
                style={{ height: rowHeight }}
                className="flex items-center border-b border-line/70"
                role="listitem"
              >
                {renderRow(item, idx)}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
