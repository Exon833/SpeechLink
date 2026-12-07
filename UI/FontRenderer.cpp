// SpeechLink - reads a TrueType font and turns its characters into smooth bitmaps.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "UI/FontRenderer.hpp"

#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <stdexcept>

namespace {

constexpr int maximumCompositeDepth = 8;
constexpr int maximumGlyphPixels = 512;           // per side; far above any size this program draws
constexpr std::size_t maximumCachedGlyphs = 4096;

// All font reads go through these: anything outside the data is an error, never a stray memory read.
std::uint8_t readByte(std::span<const unsigned char> data, std::size_t offset) {
    if (offset >= data.size()) throw std::runtime_error("font data is cut short");
    return data[offset];
}
std::uint16_t readUnsigned16(std::span<const unsigned char> data, std::size_t offset) {
    return static_cast<std::uint16_t>((readByte(data, offset) << 8) | readByte(data, offset + 1));
}
std::int16_t readSigned16(std::span<const unsigned char> data, std::size_t offset) {
    return static_cast<std::int16_t>(readUnsigned16(data, offset));
}
std::uint32_t readUnsigned32(std::span<const unsigned char> data, std::size_t offset) {
    return (static_cast<std::uint32_t>(readUnsigned16(data, offset)) << 16) | readUnsigned16(data, offset + 2);
}
float readFixed2Dot14(std::span<const unsigned char> data, std::size_t offset) {
    return static_cast<float>(readSigned16(data, offset)) / 16384.0f;
}

// Signed-area accumulation (after font-rs): each line adds, per pixel row, the change in covered area.
class CoverageAccumulator {
public:
    CoverageAccumulator(int widthIn, int heightIn)
        : width(widthIn), height(heightIn), accumulation(static_cast<std::size_t>(widthIn * heightIn) + 4, 0.0f) {}

    void addLine(float startX, float startY, float endX, float endY) {
        if (std::fabs(startY - endY) <= 1e-6f) return;  // horizontal lines cover no area change
        const float direction = startY < endY ? 1.0f : -1.0f;
        if (startY > endY) {
            std::swap(startX, endX);
            std::swap(startY, endY);
        }
        const float xPerY = (endX - startX) / (endY - startY);
        float x = startX;
        if (startY < 0.0f) x -= startY * xPerY;
        const int firstRow = std::max(0, static_cast<int>(startY));
        const int lastRow = std::min(height, static_cast<int>(std::ceil(endY)));
        for (int row = firstRow; row < lastRow; ++row) {
            const long rowStart = static_cast<long>(row) * width;
            const float rowHeight = std::min(static_cast<float>(row + 1), endY) - std::max(static_cast<float>(row), startY);
            const float nextX = x + xPerY * rowHeight;
            const float areaChange = rowHeight * direction;
            const float leftX = std::min(x, nextX), rightX = std::max(x, nextX);
            const float leftFloor = std::floor(leftX), rightCeil = std::ceil(rightX);
            const long leftPixel = static_cast<long>(leftFloor), rightPixel = static_cast<long>(rightCeil);
            if (rightPixel <= leftPixel + 1) {  // the line stays within one pixel column in this row
                const float middleFraction = 0.5f * (x + nextX) - leftFloor;
                add(rowStart + leftPixel, areaChange - areaChange * middleFraction);
                add(rowStart + leftPixel + 1, areaChange * middleFraction);
            } else {  // the line crosses several columns: split its area exactly between them
                const float inverseWidth = 1.0f / (rightX - leftX);
                const float leftFraction = leftX - leftFloor;
                const float firstArea = 0.5f * inverseWidth * (1.0f - leftFraction) * (1.0f - leftFraction);
                const float rightFraction = rightX - rightCeil + 1.0f;
                const float lastArea = 0.5f * inverseWidth * rightFraction * rightFraction;
                add(rowStart + leftPixel, areaChange * firstArea);
                if (rightPixel == leftPixel + 2) {
                    add(rowStart + leftPixel + 1, areaChange * (1.0f - firstArea - lastArea));
                } else {
                    const float secondArea = inverseWidth * (1.5f - leftFraction);
                    add(rowStart + leftPixel + 1, areaChange * (secondArea - firstArea));
                    for (long column = leftPixel + 2; column < rightPixel - 1; ++column) add(rowStart + column, areaChange * inverseWidth);
                    const float coveredBeforeLast = secondArea + static_cast<float>(rightPixel - leftPixel - 3) * inverseWidth;
                    add(rowStart + rightPixel - 1, areaChange * (1.0f - coveredBeforeLast - lastArea));
                }
                add(rowStart + rightPixel, areaChange * lastArea);
            }
            x = nextX;
        }
    }

    // A running sum turns the area changes into coverage; the absolute value makes both winding directions fill.
    std::vector<std::uint8_t> finish() const {
        std::vector<std::uint8_t> coverage(static_cast<std::size_t>(width * height));
        float runningSum = 0.0f;
        for (std::size_t index = 0; index < coverage.size(); ++index) {
            runningSum += accumulation[index];
            coverage[index] = static_cast<std::uint8_t>(std::min(1.0f, std::fabs(runningSum)) * 255.0f + 0.5f);
        }
        return coverage;
    }

private:
    void add(long index, float value) {
        if (index >= 0 && static_cast<std::size_t>(index) < accumulation.size()) accumulation[static_cast<std::size_t>(index)] += value;
    }
    int width, height;
    std::vector<float> accumulation;
};

}  // namespace

bool nextCodePoint(std::string_view text, std::size_t& position, char32_t& codePointOut) {
    if (position >= text.size()) return false;
    const auto lead = static_cast<unsigned char>(text[position++]);
    const int extraBytes = lead < 0x80 ? 0 : (lead & 0xE0) == 0xC0 ? 1 : (lead & 0xF0) == 0xE0 ? 2 : (lead & 0xF8) == 0xF0 ? 3 : -1;
    if (extraBytes < 0) {
        codePointOut = 0xFFFD;
        return true;
    }
    char32_t codePoint = extraBytes == 0 ? lead : static_cast<char32_t>(lead & (0x3F >> extraBytes));
    for (int index = 0; index < extraBytes; ++index) {
        if (position >= text.size() || (static_cast<unsigned char>(text[position]) & 0xC0) != 0x80) {
            codePointOut = 0xFFFD;
            return true;
        }
        codePoint = (codePoint << 6) | (static_cast<unsigned char>(text[position++]) & 0x3F);
    }
    codePointOut = codePoint;
    return true;
}

TrueTypeFont::TrueTypeFont(std::span<const unsigned char> fontFile, float pixelsPerEm) : font(fontFile) {
    std::size_t headOffset = 0, hheaOffset = 0, maxpOffset = 0, cmapOffset = 0;
    const std::uint16_t tableCount = readUnsigned16(font, 4);
    for (std::uint16_t table = 0; table < tableCount; ++table) {
        const std::size_t record = 12 + 16u * table;
        const char tag[4] = {static_cast<char>(readByte(font, record)), static_cast<char>(readByte(font, record + 1)),
                             static_cast<char>(readByte(font, record + 2)), static_cast<char>(readByte(font, record + 3))};
        const std::size_t offset = readUnsigned32(font, record + 8), length = readUnsigned32(font, record + 12);
        if (offset > font.size() || length > font.size() - offset) throw std::runtime_error("font table outside the file");
        if (std::memcmp(tag, "head", 4) == 0) headOffset = offset;
        if (std::memcmp(tag, "hhea", 4) == 0) hheaOffset = offset;
        if (std::memcmp(tag, "maxp", 4) == 0) maxpOffset = offset;
        if (std::memcmp(tag, "cmap", 4) == 0) cmapOffset = offset;
        if (std::memcmp(tag, "hmtx", 4) == 0) hmtxOffset = offset;
        if (std::memcmp(tag, "loca", 4) == 0) locaOffset = offset;
        if (std::memcmp(tag, "glyf", 4) == 0) {
            glyfOffset = offset;
            glyfLength = length;
        }
    }
    if (headOffset == 0 || hheaOffset == 0 || maxpOffset == 0 || cmapOffset == 0 || hmtxOffset == 0 || locaOffset == 0 ||
        glyfOffset == 0) {
        throw std::runtime_error("not a TrueType outline font (a required table is missing)");
    }
    const std::uint16_t unitsPerEm = readUnsigned16(font, headOffset + 18);
    if (unitsPerEm < 16 || pixelsPerEm <= 0.0f) throw std::runtime_error("invalid font size");
    longLocaOffsets = readSigned16(font, headOffset + 50) != 0;
    glyphCount = readUnsigned16(font, maxpOffset + 4);
    horizontalMetricCount = readUnsigned16(font, hheaOffset + 34);
    if (glyphCount == 0 || horizontalMetricCount == 0) throw std::runtime_error("font has no glyphs");
    scale = pixelsPerEm / static_cast<float>(unitsPerEm);
    ascentPixels = static_cast<int>(std::ceil(static_cast<float>(readSigned16(font, hheaOffset + 4)) * scale));
    descentPixels = static_cast<int>(std::ceil(-static_cast<float>(readSigned16(font, hheaOffset + 6)) * scale));

    // Prefer the full-Unicode character map (format 12); fall back to the basic one (format 4).
    const std::uint16_t subtableCount = readUnsigned16(font, cmapOffset + 2);
    for (std::uint16_t subtable = 0; subtable < subtableCount; ++subtable) {
        const std::size_t record = cmapOffset + 4 + 8u * subtable;
        const std::uint16_t platform = readUnsigned16(font, record), encoding = readUnsigned16(font, record + 2);
        const std::size_t offset = cmapOffset + readUnsigned32(font, record + 4);
        const std::uint16_t format = readUnsigned16(font, offset);
        const bool unicode = platform == 0 || (platform == 3 && (encoding == 1 || encoding == 10));
        if (unicode && format == 12) {
            cmapSubtableOffset = offset;
            cmapIsFormat12 = true;
            break;
        }
        if (unicode && format == 4 && cmapSubtableOffset == 0) cmapSubtableOffset = offset;
    }
    if (cmapSubtableOffset == 0) throw std::runtime_error("font has no Unicode character map");
}

std::uint16_t TrueTypeFont::glyphIndexFor(char32_t codePoint) const {
    std::uint32_t glyph = 0;
    if (cmapIsFormat12) {
        const std::uint32_t groupCount = readUnsigned32(font, cmapSubtableOffset + 12);
        std::uint32_t low = 0, high = groupCount;
        while (low < high) {  // groups are sorted by start code
            const std::uint32_t middle = low + (high - low) / 2;
            const std::size_t group = cmapSubtableOffset + 16 + 12u * middle;
            const std::uint32_t start = readUnsigned32(font, group), end = readUnsigned32(font, group + 4);
            if (codePoint < start) {
                high = middle;
            } else if (codePoint > end) {
                low = middle + 1;
            } else {
                glyph = readUnsigned32(font, group + 8) + (codePoint - start);
                break;
            }
        }
    } else if (codePoint <= 0xFFFF) {
        const std::size_t segmentCountTimes2 = readUnsigned16(font, cmapSubtableOffset + 6);
        const std::size_t endCodes = cmapSubtableOffset + 14, startCodes = endCodes + segmentCountTimes2 + 2;
        const std::size_t deltas = startCodes + segmentCountTimes2, rangeOffsets = deltas + segmentCountTimes2;
        for (std::size_t segment = 0; segment < segmentCountTimes2; segment += 2) {
            if (readUnsigned16(font, endCodes + segment) < codePoint) continue;
            const std::uint16_t start = readUnsigned16(font, startCodes + segment);
            if (start > codePoint) break;
            const std::uint16_t delta = readUnsigned16(font, deltas + segment);
            const std::uint16_t rangeOffset = readUnsigned16(font, rangeOffsets + segment);
            if (rangeOffset == 0) {
                glyph = (codePoint + delta) & 0xFFFF;
            } else {
                const std::uint16_t stored = readUnsigned16(font, rangeOffsets + segment + rangeOffset + 2 * (codePoint - start));
                glyph = stored == 0 ? 0 : (stored + delta) & 0xFFFF;
            }
            break;
        }
    }
    return glyph < glyphCount ? static_cast<std::uint16_t>(glyph) : 0;  // 0 = the font's "missing character" box
}

float TrueTypeFont::advanceFor(char32_t codePoint) const {
    const std::uint16_t metric = std::min<std::uint16_t>(glyphIndexFor(codePoint), static_cast<std::uint16_t>(horizontalMetricCount - 1));
    return static_cast<float>(readUnsigned16(font, hmtxOffset + 4u * metric)) * scale;
}

bool TrueTypeFont::glyphLocation(std::uint16_t glyphIndex, std::size_t& start, std::size_t& length) const {
    if (glyphIndex >= glyphCount) return false;
    const std::size_t begin = longLocaOffsets ? readUnsigned32(font, locaOffset + 4u * glyphIndex)
                                              : 2u * readUnsigned16(font, locaOffset + 2u * glyphIndex);
    const std::size_t end = longLocaOffsets ? readUnsigned32(font, locaOffset + 4u * (glyphIndex + 1u))
                                            : 2u * readUnsigned16(font, locaOffset + 2u * (glyphIndex + 1u));
    if (begin > end || end > glyfLength) return false;
    start = glyfOffset + begin;
    length = end - begin;
    return true;
}

void TrueTypeFont::appendOutline(std::uint16_t glyphIndex, const float transform[6],
                                 std::vector<std::vector<Point>>& contours, int depth) const {
    std::size_t start = 0, length = 0;
    if (depth > maximumCompositeDepth || !glyphLocation(glyphIndex, start, length) || length < 10) return;  // e.g. space
    const auto apply = [&](float x, float y) {
        return Point{transform[0] * x + transform[2] * y + transform[4], transform[1] * x + transform[3] * y + transform[5]};
    };
    const std::int16_t contourCount = readSigned16(font, start);

    if (contourCount < 0) {  // composite: other glyphs, each moved, scaled or turned
        std::size_t position = start + 10;
        for (int component = 0; component < 64; ++component) {
            const std::uint16_t flags = readUnsigned16(font, position);
            const std::uint16_t componentGlyph = readUnsigned16(font, position + 2);
            position += 4;
            float offsetX = 0, offsetY = 0;
            if (flags & 0x0001) {  // arguments are 16-bit words
                offsetX = readSigned16(font, position);
                offsetY = readSigned16(font, position + 2);
                position += 4;
            } else {
                offsetX = static_cast<std::int8_t>(readByte(font, position));
                offsetY = static_cast<std::int8_t>(readByte(font, position + 1));
                position += 2;
            }
            if (!(flags & 0x0002)) offsetX = offsetY = 0;  // point matching is not used by this font; ignore it
            float a = 1, b = 0, c = 0, d = 1;
            if (flags & 0x0008) {
                a = d = readFixed2Dot14(font, position);
                position += 2;
            } else if (flags & 0x0040) {
                a = readFixed2Dot14(font, position);
                d = readFixed2Dot14(font, position + 2);
                position += 4;
            } else if (flags & 0x0080) {
                a = readFixed2Dot14(font, position);
                b = readFixed2Dot14(font, position + 2);
                c = readFixed2Dot14(font, position + 4);
                d = readFixed2Dot14(font, position + 6);
                position += 8;
            }
            const float combined[6] = {transform[0] * a + transform[2] * b, transform[1] * a + transform[3] * b,
                                       transform[0] * c + transform[2] * d, transform[1] * c + transform[3] * d,
                                       transform[0] * offsetX + transform[2] * offsetY + transform[4],
                                       transform[1] * offsetX + transform[3] * offsetY + transform[5]};
            appendOutline(componentGlyph, combined, contours, depth + 1);
            if (!(flags & 0x0020)) break;  // no more components
        }
        return;
    }

    // Simple glyph: contour end points, instructions (skipped), then flags and coordinates.
    std::vector<std::uint16_t> contourEnds(static_cast<std::size_t>(contourCount));
    for (std::size_t index = 0; index < contourEnds.size(); ++index) contourEnds[index] = readUnsigned16(font, start + 10 + 2 * index);
    if (contourEnds.empty()) return;
    const std::size_t pointCount = static_cast<std::size_t>(contourEnds.back()) + 1;
    std::size_t position = start + 10 + 2 * contourEnds.size();
    position += 2 + readUnsigned16(font, position);
    std::vector<std::uint8_t> flags;
    flags.reserve(pointCount);
    while (flags.size() < pointCount) {
        const std::uint8_t flag = readByte(font, position++);
        flags.push_back(flag);
        if (flag & 0x08) {  // repeated flag
            for (std::uint8_t repeat = readByte(font, position++); repeat > 0 && flags.size() < pointCount; --repeat) flags.push_back(flag);
        }
    }
    std::vector<Point> points(pointCount);
    for (int axis = 0; axis < 2; ++axis) {
        const std::uint8_t shortBit = axis == 0 ? 0x02 : 0x04, sameOrPositiveBit = axis == 0 ? 0x10 : 0x20;
        float value = 0;
        for (std::size_t index = 0; index < pointCount; ++index) {
            if (flags[index] & shortBit) {
                const float delta = readByte(font, position++);
                value += (flags[index] & sameOrPositiveBit) ? delta : -delta;
            } else if (!(flags[index] & sameOrPositiveBit)) {
                value += readSigned16(font, position);
                position += 2;
            }
            (axis == 0 ? points[index].x : points[index].y) = value;
        }
    }

    // Quadratic curves become short straight lines; the step count follows the curve's size in pixels.
    std::size_t contourStart = 0;
    for (const std::uint16_t contourEnd : contourEnds) {
        if (contourEnd < contourStart || contourEnd >= pointCount) return;
        const std::size_t size = contourEnd - contourStart + 1;
        auto pointAt = [&](std::size_t offset) { return points[contourStart + offset % size]; };
        auto onCurveAt = [&](std::size_t offset) { return (flags[contourStart + offset % size] & 0x01) != 0; };
        auto midpoint = [](Point first, Point second) { return Point{(first.x + second.x) / 2, (first.y + second.y) / 2}; };
        std::size_t first = 0;
        while (first < size && !onCurveAt(first)) ++first;
        std::vector<Point> polygon;
        Point current = first < size ? pointAt(first) : midpoint(pointAt(0), pointAt(1));
        if (first == size) first = 0;
        polygon.push_back(apply(current.x, current.y));
        for (std::size_t step = 1; step <= size; ++step) {
            const Point next = pointAt(first + step);
            if (onCurveAt(first + step)) {
                current = next;
                polygon.push_back(apply(current.x, current.y));
                continue;
            }
            const Point end = onCurveAt(first + step + 1) ? pointAt(first + step + 1) : midpoint(next, pointAt(first + step + 1));
            const float bendX = (current.x - 2 * next.x + end.x) * scale, bendY = (current.y - 2 * next.y + end.y) * scale;
            const int segments = 1 + static_cast<int>(std::sqrt(std::sqrt(3.0f * (bendX * bendX + bendY * bendY))));
            for (int segment = 1; segment <= segments; ++segment) {
                const float t = static_cast<float>(segment) / static_cast<float>(segments), u = 1 - t;
                polygon.push_back(apply(u * u * current.x + 2 * u * t * next.x + t * t * end.x,
                                        u * u * current.y + 2 * u * t * next.y + t * t * end.y));
            }
            current = end;
            if (onCurveAt(first + step + 1)) ++step;  // that point was the curve's end
        }
        contours.push_back(std::move(polygon));
        contourStart = static_cast<std::size_t>(contourEnd) + 1;
    }
}

GlyphBitmap TrueTypeFont::rasterize(std::uint16_t glyphIndex) const {
    const float identity[6] = {1, 0, 0, 1, 0, 0};
    std::vector<std::vector<Point>> contours;
    appendOutline(glyphIndex, identity, contours, 0);
    float minimumX = INFINITY, minimumY = INFINITY, maximumX = -INFINITY, maximumY = -INFINITY;
    for (const auto& contour : contours) {
        for (const Point& point : contour) {
            minimumX = std::min(minimumX, point.x * scale);
            maximumX = std::max(maximumX, point.x * scale);
            minimumY = std::min(minimumY, point.y * scale);
            maximumY = std::max(maximumY, point.y * scale);
        }
    }
    GlyphBitmap glyph;
    if (contours.empty() || !(maximumX > minimumX) || !(maximumY > minimumY)) return glyph;  // nothing to draw
    glyph.left = static_cast<int>(std::floor(minimumX));
    glyph.top = static_cast<int>(std::ceil(maximumY));
    glyph.width = static_cast<int>(std::ceil(maximumX)) - glyph.left + 1;
    glyph.height = glyph.top - static_cast<int>(std::floor(minimumY)) + 1;
    if (glyph.width > maximumGlyphPixels || glyph.height > maximumGlyphPixels) return GlyphBitmap{};
    CoverageAccumulator accumulator(glyph.width, glyph.height);
    for (const auto& contour : contours) {
        for (std::size_t index = 0; index < contour.size(); ++index) {
            const Point& from = contour[index];
            const Point& to = contour[(index + 1) % contour.size()];  // closes the contour
            accumulator.addLine(from.x * scale - static_cast<float>(glyph.left), static_cast<float>(glyph.top) - from.y * scale,
                                to.x * scale - static_cast<float>(glyph.left), static_cast<float>(glyph.top) - to.y * scale);
        }
    }
    glyph.coverage = accumulator.finish();
    return glyph;
}

const GlyphBitmap& TrueTypeFont::glyphFor(char32_t codePoint) {
    if (const auto cached = glyphCache.find(codePoint); cached != glyphCache.end()) return cached->second;
    if (glyphCache.size() >= maximumCachedGlyphs) glyphCache.clear();
    GlyphBitmap glyph;
    try {
        glyph = rasterize(glyphIndexFor(codePoint));
    } catch (const std::exception& error) {
        logError("Cannot draw character U+{:04X}: {}", static_cast<std::uint32_t>(codePoint), error.what());
    }
    return glyphCache.emplace(codePoint, std::move(glyph)).first->second;
}
