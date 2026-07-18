package app

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"

	"github.com/skip2/go-qrcode"
)

const (
	styledQRSize      = 512
	qrRenderScale     = 2
	finderPatternSize = 7
)

var (
	styledQRBlue  = color.RGBA{R: 34, G: 158, B: 217, A: 255}
	styledQRWhite = color.RGBA{R: 255, G: 255, B: 255, A: 255}
)

func encodeStyledQR(content string) ([]byte, error) {
	code, err := qrcode.New(content, qrcode.High)
	if err != nil {
		return nil, err
	}
	bitmap := code.Bitmap()
	renderSize := styledQRSize * qrRenderScale
	canvas := image.NewRGBA(image.Rect(0, 0, renderSize, renderSize))
	draw.Draw(canvas, canvas.Bounds(), &image.Uniform{C: styledQRWhite}, image.Point{}, draw.Src)

	moduleSize := float64(renderSize) / float64(len(bitmap))
	finderOrigins := qrFinderOrigins(bitmap)
	for y, row := range bitmap {
		for x, enabled := range row {
			if !enabled || qrFinderModule(x, y, finderOrigins) {
				continue
			}
			inset := moduleSize * 0.02
			fillRoundedRect(canvas,
				float64(x)*moduleSize+inset,
				float64(y)*moduleSize+inset,
				float64(x+1)*moduleSize-inset,
				float64(y+1)*moduleSize-inset,
				moduleSize*0.28,
				styledQRBlue,
			)
		}
	}
	for _, origin := range finderOrigins {
		drawFinderPattern(canvas, origin[0], origin[1], moduleSize)
	}
	drawQRBadge(canvas, moduleSize)

	output := downsampleRGBA(canvas, qrRenderScale)
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, output); err != nil {
		return nil, err
	}
	return encoded.Bytes(), nil
}

func qrFinderOrigins(bitmap [][]bool) [][2]int {
	quietZone := len(bitmap)
	for y, row := range bitmap {
		for x, enabled := range row {
			if enabled {
				quietZone = min(quietZone, x, y)
			}
		}
	}
	farEdge := len(bitmap) - quietZone - finderPatternSize
	return [][2]int{{quietZone, quietZone}, {farEdge, quietZone}, {quietZone, farEdge}}
}

func qrFinderModule(x, y int, origins [][2]int) bool {
	for _, origin := range origins {
		if x >= origin[0] && x < origin[0]+finderPatternSize &&
			y >= origin[1] && y < origin[1]+finderPatternSize {
			return true
		}
	}
	return false
}

func drawFinderPattern(canvas *image.RGBA, x, y int, moduleSize float64) {
	left := float64(x) * moduleSize
	top := float64(y) * moduleSize
	fillRoundedRect(canvas, left, top, left+7*moduleSize, top+7*moduleSize, 1.45*moduleSize, styledQRBlue)
	fillRoundedRect(canvas, left+moduleSize, top+moduleSize, left+6*moduleSize, top+6*moduleSize, moduleSize, styledQRWhite)
	fillRoundedRect(canvas, left+2*moduleSize, top+2*moduleSize, left+5*moduleSize, top+5*moduleSize, 0.8*moduleSize, styledQRBlue)
}

func drawQRBadge(canvas *image.RGBA, moduleSize float64) {
	center := float64(canvas.Bounds().Dx()) / 2
	fillCircle(canvas, center, center, 3.15*moduleSize, styledQRWhite)
	fillCircle(canvas, center, center, 2.35*moduleSize, styledQRBlue)

	lineWidth := 0.48 * moduleSize
	startX, startY := center-0.9*moduleSize, center+0.9*moduleSize
	endX, endY := center+0.9*moduleSize, center-0.9*moduleSize
	fillLine(canvas, startX, startY, endX, endY, lineWidth, styledQRWhite)
	fillLine(canvas, endX, endY, center-0.05*moduleSize, endY, lineWidth, styledQRWhite)
	fillLine(canvas, endX, endY, endX, center+0.05*moduleSize, lineWidth, styledQRWhite)
}

func fillRoundedRect(canvas *image.RGBA, left, top, right, bottom, radius float64, fill color.RGBA) {
	for y := max(0, int(math.Floor(top))); y < min(canvas.Bounds().Dy(), int(math.Ceil(bottom))); y++ {
		for x := max(0, int(math.Floor(left))); x < min(canvas.Bounds().Dx(), int(math.Ceil(right))); x++ {
			centerX := min(max(float64(x)+0.5, left+radius), right-radius)
			centerY := min(max(float64(y)+0.5, top+radius), bottom-radius)
			deltaX := float64(x) + 0.5 - centerX
			deltaY := float64(y) + 0.5 - centerY
			if deltaX*deltaX+deltaY*deltaY <= radius*radius {
				canvas.SetRGBA(x, y, fill)
			}
		}
	}
}

func fillCircle(canvas *image.RGBA, centerX, centerY, radius float64, fill color.RGBA) {
	radiusSquared := radius * radius
	for y := max(0, int(math.Floor(centerY-radius))); y < min(canvas.Bounds().Dy(), int(math.Ceil(centerY+radius))); y++ {
		for x := max(0, int(math.Floor(centerX-radius))); x < min(canvas.Bounds().Dx(), int(math.Ceil(centerX+radius))); x++ {
			deltaX := float64(x) + 0.5 - centerX
			deltaY := float64(y) + 0.5 - centerY
			if deltaX*deltaX+deltaY*deltaY <= radiusSquared {
				canvas.SetRGBA(x, y, fill)
			}
		}
	}
}

func fillLine(canvas *image.RGBA, startX, startY, endX, endY, width float64, fill color.RGBA) {
	minX := max(0, int(math.Floor(min(startX, endX)-width)))
	maxX := min(canvas.Bounds().Dx(), int(math.Ceil(max(startX, endX)+width)))
	minY := max(0, int(math.Floor(min(startY, endY)-width)))
	maxY := min(canvas.Bounds().Dy(), int(math.Ceil(max(startY, endY)+width)))
	lineX, lineY := endX-startX, endY-startY
	lineLengthSquared := lineX*lineX + lineY*lineY
	radiusSquared := width * width / 4
	for y := minY; y < maxY; y++ {
		for x := minX; x < maxX; x++ {
			pointX, pointY := float64(x)+0.5, float64(y)+0.5
			position := ((pointX-startX)*lineX + (pointY-startY)*lineY) / lineLengthSquared
			position = min(max(position, 0), 1)
			closestX := startX + position*lineX
			closestY := startY + position*lineY
			deltaX, deltaY := pointX-closestX, pointY-closestY
			if deltaX*deltaX+deltaY*deltaY <= radiusSquared {
				canvas.SetRGBA(x, y, fill)
			}
		}
	}
}

func downsampleRGBA(source *image.RGBA, scale int) *image.RGBA {
	output := image.NewRGBA(image.Rect(0, 0, source.Bounds().Dx()/scale, source.Bounds().Dy()/scale))
	divisor := uint32(scale * scale)
	for y := range output.Bounds().Dy() {
		for x := range output.Bounds().Dx() {
			var red, green, blue uint32
			for sampleY := range scale {
				for sampleX := range scale {
					pixel := source.RGBAAt(x*scale+sampleX, y*scale+sampleY)
					red += uint32(pixel.R)
					green += uint32(pixel.G)
					blue += uint32(pixel.B)
				}
			}
			output.SetRGBA(x, y, color.RGBA{R: uint8(red / divisor), G: uint8(green / divisor), B: uint8(blue / divisor), A: 255})
		}
	}
	return output
}
