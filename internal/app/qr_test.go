package app

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestEncodeStyledQR(t *testing.T) {
	t.Parallel()
	encoded, err := encodeStyledQR("https://short.example.test/7VGX3rir")
	if err != nil {
		t.Fatalf("encodeStyledQR: %v", err)
	}
	qrImage, err := png.Decode(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("decode PNG: %v", err)
	}
	if qrImage.Bounds().Dx() != styledQRSize || qrImage.Bounds().Dy() != styledQRSize {
		t.Fatalf("QR dimensions = %v, want %dx%d", qrImage.Bounds(), styledQRSize, styledQRSize)
	}

	corners := []image.Point{{}, {X: styledQRSize - 1}, {Y: styledQRSize - 1}, {X: styledQRSize - 1, Y: styledQRSize - 1}}
	for _, point := range corners {
		if got := color.RGBAModel.Convert(qrImage.At(point.X, point.Y)); got != styledQRWhite {
			t.Fatalf("quiet-zone corner color = %v, want %v", got, styledQRWhite)
		}
	}

	bluePixels := 0
	for y := qrImage.Bounds().Min.Y; y < qrImage.Bounds().Max.Y; y++ {
		for x := qrImage.Bounds().Min.X; x < qrImage.Bounds().Max.X; x++ {
			if color.RGBAModel.Convert(qrImage.At(x, y)) == styledQRBlue {
				bluePixels++
			}
		}
	}
	if bluePixels < 10_000 {
		t.Fatalf("QR contains only %d solid blue pixels", bluePixels)
	}
}
