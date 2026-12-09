<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/QrCodeGenerator.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class QrCodeGenerator
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Self-contained ISO/IEC 18004 QR Code (Byte mode, Error Correction Level M) SVG generator.
 *
 * Generates crisp inline SVG QR codes locally on the server with zero external dependencies
 * so TOTP secrets are never transmitted to third-party QR rendering APIs.
 */

class QrCodeGenerator {

	/**
	 * Version specifications for Error Correction Level M (Versions 1 to 12).
	 * Format: version => [ecPerBlock, group1Blocks, group1DataLen, group2Blocks, group2DataLen, alignmentCenters]
	 *
	 * @var array
	 */
	protected static $_versionSpecs = array(
		1 => array(10, 1, 16, 0, 0, array()),
		2 => array(16, 1, 28, 0, 0, array(6, 18)),
		3 => array(26, 1, 44, 0, 0, array(6, 22)),
		4 => array(18, 2, 32, 0, 0, array(6, 26)),
		5 => array(24, 2, 43, 0, 0, array(6, 30)),
		6 => array(16, 4, 27, 0, 0, array(6, 34)),
		7 => array(18, 4, 31, 0, 0, array(6, 22, 38)),
		8 => array(22, 2, 38, 2, 39, array(6, 24, 42)),
		9 => array(22, 3, 36, 2, 37, array(6, 26, 46)),
		10 => array(26, 4, 43, 1, 44, array(6, 28, 50)),
		11 => array(30, 1, 50, 4, 51, array(6, 30, 54)),
		12 => array(22, 6, 36, 2, 37, array(6, 32, 58)),
	);

	/** @var array GF(256) exponent table */
	protected static $_gfExp = array();

	/** @var array GF(256) logarithm table */
	protected static $_gfLog = array();

	/** @var boolean Whether Galois Field tables have been initialized */
	protected static $_gfInitialized = false;

	/**
	 * Generate an inline SVG QR code markup for the given payload.
	 *
	 * @param string $data UTF-8/ASCII payload (e.g. otpauth://totp/...)
	 * @param int $size Rendered pixel width/height attribute
	 * @param int $quietZone Quiet zone width in modules (standard minimum is 4)
	 * @return string SVG XML markup
	 */
	public function renderSvg($data, $size = 220, $quietZone = 4) {
		$matrix = $this->encode((string) $data);
		$moduleCount = count($matrix);
		$quietZone = max(2, (int) $quietZone);
		$viewBoxSize = $moduleCount + ($quietZone * 2);
		$size = max(120, (int) $size);

		$pathData = '';
		for ($y = 0; $y < $moduleCount; $y++) {
			$runStart = -1;
			for ($x = 0; $x <= $moduleCount; $x++) {
				$isDark = ($x < $moduleCount) && ($matrix[$y][$x] === 1);
				if ($isDark && $runStart === -1) {
					$runStart = $x;
				} elseif (!$isDark && $runStart !== -1) {
					$runLen = $x - $runStart;
					$px = $runStart + $quietZone;
					$py = $y + $quietZone;
					$pathData .= 'M' . $px . ',' . $py . 'h' . $runLen . 'v1h-' . $runLen . 'z';
					$runStart = -1;
				}
			}
		}

		return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $viewBoxSize . ' ' . $viewBoxSize . '" '
			. 'width="' . $size . '" height="' . $size . '" role="img" '
			. 'shape-rendering="crispEdges" aria-label="QR Code">'
			. '<rect width="' . $viewBoxSize . '" height="' . $viewBoxSize . '" fill="#ffffff"/>'
			. '<path d="' . $pathData . '" fill="#000000"/>'
			. '</svg>';
	}

	/**
	 * Encode raw byte data into a 2D QR code module matrix (0 = light, 1 = dark).
	 *
	 * @param string $data
	 * @return array 2D array [y][x] of 0 or 1
	 * @throws InvalidArgumentException If data exceeds maximum supported capacity
	 */
	public function encode($data) {
		$this->_initGaloisField();
		$data = (string) $data;
		$dataLen = strlen($data);

		$version = $this->_selectVersion($dataLen);
		$spec = self::$_versionSpecs[$version];
		list($ecPerBlock, $g1Blocks, $g1DataLen, $g2Blocks, $g2DataLen, $alignmentCenters) = $spec;

		$totalDataCodewords = ($g1Blocks * $g1DataLen) + ($g2Blocks * $g2DataLen);
		$dataCodewords = $this->_buildDataCodewords($data, $version, $totalDataCodewords);
		$finalCodewords = $this->_interleaveBlocks($dataCodewords, $ecPerBlock, $g1Blocks, $g1DataLen, $g2Blocks, $g2DataLen);

		$size = ($version * 4) + 17;
		$matrix = array_fill(0, $size, array_fill(0, $size, 0));
		$isFunction = array_fill(0, $size, array_fill(0, $size, false));

		$this->_drawFunctionPatterns($matrix, $isFunction, $version, $size, $alignmentCenters);
		$this->_drawCodewords($matrix, $isFunction, $finalCodewords, $size);

		// Evaluate all 8 mask patterns and pick the one with the lowest ISO/IEC 18004 penalty score
		$bestMask = 0;
		$bestScore = PHP_INT_MAX;
		$bestMatrix = null;

		for ($mask = 0; $mask < 8; $mask++) {
			$candidate = $matrix;
			$this->_applyMask($candidate, $isFunction, $size, $mask);
			$this->_drawFormatBits($candidate, $size, $mask);
			$score = $this->_evaluatePenalty($candidate, $size);
			if ($score < $bestScore) {
				$bestScore = $score;
				$bestMask = $mask;
				$bestMatrix = $candidate;
			}
		}

		return $bestMatrix;
	}

	/**
	 * Select the smallest QR version (1..12) capable of holding $byteLen bytes at EC Level M.
	 *
	 * @param int $byteLen
	 * @return int
	 */
	protected function _selectVersion($byteLen) {
		foreach (self::$_versionSpecs as $version => $spec) {
			$totalDataBytes = ($spec[1] * $spec[2]) + ($spec[3] * $spec[4]);
			$charCountBits = ($version <= 9) ? 8 : 16;
			$requiredBits = 4 + $charCountBits + ($byteLen * 8);
			if ($requiredBits <= ($totalDataBytes * 8)) {
				return $version;
			}
		}

		throw new InvalidArgumentException('QR code payload exceeds maximum supported byte capacity.');
	}

	/**
	 * Encode payload in Byte Mode (0100) and pad to the version's exact data codeword count.
	 *
	 * @param string $data
	 * @param int $version
	 * @param int $totalDataCodewords
	 * @return array Array of bytes (0..255)
	 */
	protected function _buildDataCodewords($data, $version, $totalDataCodewords) {
		$bits = array();
		$dataLen = strlen($data);
		$charCountBits = ($version <= 9) ? 8 : 16;

		// Mode indicator: Byte mode = 0100
		$this->_appendBits($bits, 0x04, 4);
		// Character count indicator
		$this->_appendBits($bits, $dataLen, $charCountBits);
		// Payload bytes
		for ($i = 0; $i < $dataLen; $i++) {
			$this->_appendBits($bits, ord($data[$i]), 8);
		}

		$capacityBits = $totalDataCodewords * 8;
		// Terminator (up to 4 zero bits)
		$terminatorLen = min(4, $capacityBits - count($bits));
		$this->_appendBits($bits, 0, $terminatorLen);

		// Pad to next byte boundary
		while ((count($bits) % 8) !== 0) {
			$bits[] = 0;
		}

		// Pack into bytes
		$codewords = array();
		$bitCount = count($bits);
		for ($i = 0; $i < $bitCount; $i += 8) {
			$byte = 0;
			for ($b = 0; $b < 8; $b++) {
				$byte = ($byte << 1) | $bits[$i + $b];
			}
			$codewords[] = $byte;
		}

		// Alternating pad bytes 0xEC, 0x11
		$padBytes = array(0xEC, 0x11);
		$padIdx = 0;
		while (count($codewords) < $totalDataCodewords) {
			$codewords[] = $padBytes[$padIdx % 2];
			$padIdx++;
		}

		return $codewords;
	}

	/**
	 * Split data codewords into RS blocks, compute EC codewords, and interleave.
	 *
	 * @param array $dataCodewords
	 * @param int $ecPerBlock
	 * @param int $g1Blocks
	 * @param int $g1DataLen
	 * @param int $g2Blocks
	 * @param int $g2DataLen
	 * @return array Final interleaved codewords
	 */
	protected function _interleaveBlocks($dataCodewords, $ecPerBlock, $g1Blocks, $g1DataLen, $g2Blocks, $g2DataLen) {
		$dataBlocks = array();
		$ecBlocks = array();
		$generator = $this->_rsGeneratorPoly($ecPerBlock);
		$offset = 0;

		for ($i = 0; $i < $g1Blocks; $i++) {
			$block = array_slice($dataCodewords, $offset, $g1DataLen);
			$offset += $g1DataLen;
			$dataBlocks[] = $block;
			$ecBlocks[] = $this->_rsComputeRemainder($block, $generator, $ecPerBlock);
		}

		for ($i = 0; $i < $g2Blocks; $i++) {
			$block = array_slice($dataCodewords, $offset, $g2DataLen);
			$offset += $g2DataLen;
			$dataBlocks[] = $block;
			$ecBlocks[] = $this->_rsComputeRemainder($block, $generator, $ecPerBlock);
		}

		$result = array();
		$maxDataLen = max($g1DataLen, $g2DataLen);
		$numBlocks = count($dataBlocks);

		for ($i = 0; $i < $maxDataLen; $i++) {
			for ($b = 0; $b < $numBlocks; $b++) {
				if ($i < count($dataBlocks[$b])) {
					$result[] = $dataBlocks[$b][$i];
				}
			}
		}

		for ($i = 0; $i < $ecPerBlock; $i++) {
			for ($b = 0; $b < $numBlocks; $b++) {
				$result[] = $ecBlocks[$b][$i];
			}
		}

		return $result;
	}

	/**
	 * Place finder patterns, separators, timing patterns, alignment patterns,
	 * dark module, reserved format areas, and version info (Version >= 7).
	 *
	 * @param array $matrix
	 * @param array $isFunction
	 * @param int $version
	 * @param int $size
	 * @param array $alignmentCenters
	 * @return void
	 */
	protected function _drawFunctionPatterns(&$matrix, &$isFunction, $version, $size, $alignmentCenters) {
		// Timing patterns
		for ($i = 0; $i < $size; $i++) {
			$dark = (($i % 2) === 0) ? 1 : 0;
			$this->_setFunctionModule($matrix, $isFunction, 6, $i, $dark);
			$this->_setFunctionModule($matrix, $isFunction, $i, 6, $dark);
		}

		// Three finder patterns + 1-module white separator
		$this->_drawFinderPattern($matrix, $isFunction, 3, 3, $size);
		$this->_drawFinderPattern($matrix, $isFunction, $size - 4, 3, $size);
		$this->_drawFinderPattern($matrix, $isFunction, 3, $size - 4, $size);

		// Alignment patterns
		$alignCount = count($alignmentCenters);
		for ($i = 0; $i < $alignCount; $i++) {
			for ($j = 0; $j < $alignCount; $j++) {
				// Skip positions overlapping the 3 finder patterns
				if (
					($i === 0 && $j === 0)
					|| ($i === 0 && $j === $alignCount - 1)
					|| ($i === $alignCount - 1 && $j === 0)
				) {
					continue;
				}
				$this->_drawAlignmentPattern($matrix, $isFunction, $alignmentCenters[$i], $alignmentCenters[$j]);
			}
		}

		// Reserve format information areas (placeholder; actual bits written after masking)
		for ($i = 0; $i <= 5; $i++) {
			$this->_setFunctionModule($matrix, $isFunction, 8, $i, 0);
			$this->_setFunctionModule($matrix, $isFunction, $i, 8, 0);
		}
		$this->_setFunctionModule($matrix, $isFunction, 8, 7, 0);
		$this->_setFunctionModule($matrix, $isFunction, 8, 8, 0);
		$this->_setFunctionModule($matrix, $isFunction, 7, 8, 0);

		for ($i = 0; $i < 8; $i++) {
			$this->_setFunctionModule($matrix, $isFunction, $size - 1 - $i, 8, 0);
		}
		for ($i = 0; $i < 7; $i++) {
			$this->_setFunctionModule($matrix, $isFunction, 8, $size - 1 - $i, 0);
		}

		// Fixed dark module at (8, 4*version + 9)
		$this->_setFunctionModule($matrix, $isFunction, 8, $size - 8, 1);

		// Version information (18-bit BCH) for Version >= 7
		if ($version >= 7) {
			$this->_drawVersionBits($matrix, $isFunction, $version, $size);
		}
	}

	/**
	 * Draw a 7x7 finder pattern centered at ($cx, $cy) with surrounding 1-module white separator.
	 *
	 * @param array $matrix
	 * @param array $isFunction
	 * @param int $cx
	 * @param int $cy
	 * @param int $size
	 * @return void
	 */
	protected function _drawFinderPattern(&$matrix, &$isFunction, $cx, $cy, $size) {
		for ($dy = -4; $dy <= 4; $dy++) {
			for ($dx = -4; $dx <= 4; $dx++) {
				$x = $cx + $dx;
				$y = $cy + $dy;
				if ($x >= 0 && $x < $size && $y >= 0 && $y < $size) {
					$dist = max(abs($dx), abs($dy));
					$dark = ($dist !== 2 && $dist !== 4) ? 1 : 0;
					$this->_setFunctionModule($matrix, $isFunction, $x, $y, $dark);
				}
			}
		}
	}

	/**
	 * Draw a 5x5 alignment pattern centered at ($cx, $cy).
	 *
	 * @param array $matrix
	 * @param array $isFunction
	 * @param int $cx
	 * @param int $cy
	 * @return void
	 */
	protected function _drawAlignmentPattern(&$matrix, &$isFunction, $cx, $cy) {
		for ($dy = -2; $dy <= 2; $dy++) {
			for ($dx = -2; $dx <= 2; $dx++) {
				$dist = max(abs($dx), abs($dy));
				$dark = ($dist !== 1) ? 1 : 0;
				$this->_setFunctionModule($matrix, $isFunction, $cx + $dx, $cy + $dy, $dark);
			}
		}
	}

	/**
	 * Compute and draw 18-bit Golay/BCH version information for Versions >= 7.
	 *
	 * @param array $matrix
	 * @param array $isFunction
	 * @param int $version
	 * @param int $size
	 * @return void
	 */
	protected function _drawVersionBits(&$matrix, &$isFunction, $version, $size) {
		$rem = $version;
		for ($i = 0; $i < 12; $i++) {
			$rem = ($rem << 1) ^ ((($rem >> 11) & 1) * 0x1F25);
		}
		$bits = ($version << 12) | $rem;

		for ($i = 0; $i < 18; $i++) {
			$bit = ($bits >> $i) & 1;
			$a = $size - 11 + ($i % 3);
			$b = (int) floor($i / 3);
			$this->_setFunctionModule($matrix, $isFunction, $a, $b, $bit);
			$this->_setFunctionModule($matrix, $isFunction, $b, $a, $bit);
		}
	}

	/**
	 * Write 15-bit BCH format information for EC Level M (00) and the selected mask (0..7).
	 *
	 * @param array $matrix
	 * @param int $size
	 * @param int $mask
	 * @return void
	 */
	protected function _drawFormatBits(&$matrix, $size, $mask) {
		// EC Level M = 0b00 (0)
		$data = (0 << 3) | ($mask & 0x07);
		$rem = $data;
		for ($i = 0; $i < 10; $i++) {
			$rem = ($rem << 1) ^ ((($rem >> 9) & 1) * 0x537);
		}
		$bits = (($data << 10) | $rem) ^ 0x5412;

		// Copy 1: around top-left finder
		for ($i = 0; $i <= 5; $i++) {
			$matrix[$i][8] = ($bits >> $i) & 1;
		}
		$matrix[7][8] = ($bits >> 6) & 1;
		$matrix[8][8] = ($bits >> 7) & 1;
		$matrix[8][7] = ($bits >> 8) & 1;
		for ($i = 9; $i < 15; $i++) {
			$matrix[8][14 - $i] = ($bits >> $i) & 1;
		}

		// Copy 2: top-right and bottom-left
		for ($i = 0; $i < 8; $i++) {
			$matrix[8][$size - 1 - $i] = ($bits >> $i) & 1;
		}
		for ($i = 8; $i < 15; $i++) {
			$matrix[$size - 15 + $i][8] = ($bits >> $i) & 1;
		}
	}

	/**
	 * Place interleaved codeword bits in the standard upward/downward 2-column zigzag.
	 *
	 * @param array $matrix
	 * @param array $isFunction
	 * @param array $codewords
	 * @param int $size
	 * @return void
	 */
	protected function _drawCodewords(&$matrix, $isFunction, $codewords, $size) {
		$bitIndex = 0;
		$totalBits = count($codewords) * 8;

		for ($right = $size - 1; $right >= 1; $right -= 2) {
			if ($right === 6) {
				$right = 5; // Skip vertical timing column
			}
			for ($vert = 0; $vert < $size; $vert++) {
				$upward = ((($right + 1) & 2) === 0);
				$y = $upward ? ($size - 1 - $vert) : $vert;
				for ($j = 0; $j < 2; $j++) {
					$x = $right - $j;
					if (!$isFunction[$y][$x]) {
						$dark = 0;
						if ($bitIndex < $totalBits) {
							$byte = $codewords[$bitIndex >> 3];
							$dark = ($byte >> (7 - ($bitIndex & 7))) & 1;
							$bitIndex++;
						}
						$matrix[$y][$x] = $dark;
					}
				}
			}
		}
	}

	/**
	 * Apply one of the 8 ISO/IEC 18004 data mask patterns to non-function modules.
	 *
	 * @param array $matrix
	 * @param array $isFunction
	 * @param int $size
	 * @param int $mask
	 * @return void
	 */
	protected function _applyMask(&$matrix, $isFunction, $size, $mask) {
		for ($y = 0; $y < $size; $y++) {
			for ($x = 0; $x < $size; $x++) {
				if ($isFunction[$y][$x]) {
					continue;
				}
				$invert = false;
				switch ($mask) {
					case 0:
						$invert = (($x + $y) % 2) === 0;
						break;
					case 1:
						$invert = ($y % 2) === 0;
						break;
					case 2:
						$invert = ($x % 3) === 0;
						break;
					case 3:
						$invert = (($x + $y) % 3) === 0;
						break;
					case 4:
						$invert = (((int) floor($y / 2) + (int) floor($x / 3)) % 2) === 0;
						break;
					case 5:
						$invert = (($x * $y) % 2) + (($x * $y) % 3) === 0;
						break;
					case 6:
						$invert = (((($x * $y) % 2) + (($x * $y) % 3)) % 2) === 0;
						break;
					case 7:
						$invert = (((($x + $y) % 2) + (($x * $y) % 3)) % 2) === 0;
						break;
				}
				if ($invert) {
					$matrix[$y][$x] ^= 1;
				}
			}
		}
	}

	/**
	 * Compute ISO/IEC 18004 mask penalty score (Rules N1-N4).
	 *
	 * @param array $matrix
	 * @param int $size
	 * @return int
	 */
	protected function _evaluatePenalty($matrix, $size) {
		$penalty = 0;
		$darkCount = 0;

		// Rule 1: Runs of >= 5 same-colored modules in rows and columns
		for ($y = 0; $y < $size; $y++) {
			$runColor = $matrix[$y][0];
			$runLen = 1;
			$darkCount += $runColor;
			for ($x = 1; $x < $size; $x++) {
				$c = $matrix[$y][$x];
				$darkCount += $c;
				if ($c === $runColor) {
					$runLen++;
					if ($runLen === 5) {
						$penalty += 3;
					} elseif ($runLen > 5) {
						$penalty += 1;
					}
				} else {
					$runColor = $c;
					$runLen = 1;
				}
			}
		}

		for ($x = 0; $x < $size; $x++) {
			$runColor = $matrix[0][$x];
			$runLen = 1;
			for ($y = 1; $y < $size; $y++) {
				$c = $matrix[$y][$x];
				if ($c === $runColor) {
					$runLen++;
					if ($runLen === 5) {
						$penalty += 3;
					} elseif ($runLen > 5) {
						$penalty += 1;
					}
				} else {
					$runColor = $c;
					$runLen = 1;
				}
			}
		}

		// Rule 2: 2x2 blocks of same color
		for ($y = 0; $y < $size - 1; $y++) {
			for ($x = 0; $x < $size - 1; $x++) {
				$c = $matrix[$y][$x];
				if (
					$c === $matrix[$y][$x + 1]
					&& $c === $matrix[$y + 1][$x]
					&& $c === $matrix[$y + 1][$x + 1]
				) {
					$penalty += 3;
				}
			}
		}

		// Rule 3: Finder-like 1:1:3:1:1 patterns (10111010000 or 00001011101)
		for ($y = 0; $y < $size; $y++) {
			for ($x = 0; $x <= $size - 11; $x++) {
				$rowSlice = array_slice($matrix[$y], $x, 11);
				if (
					$rowSlice === array(1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
					|| $rowSlice === array(0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
				) {
					$penalty += 40;
				}
			}
		}
		for ($x = 0; $x < $size; $x++) {
			for ($y = 0; $y <= $size - 11; $y++) {
				$colSlice = array();
				for ($k = 0; $k < 11; $k++) {
					$colSlice[] = $matrix[$y + $k][$x];
				}
				if (
					$colSlice === array(1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
					|| $colSlice === array(0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
				) {
					$penalty += 40;
				}
			}
		}

		// Rule 4: Balance of dark and light modules
		$total = $size * $size;
		$k = (int) floor(abs(($darkCount * 20) - ($total * 10)) / $total);
		$penalty += $k * 10;

		return $penalty;
	}

	/**
	 * Set a function pattern module and mark it immutable for data placement and masking.
	 *
	 * @param array $matrix
	 * @param array $isFunction
	 * @param int $x
	 * @param int $y
	 * @param int $dark
	 * @return void
	 */
	protected function _setFunctionModule(&$matrix, &$isFunction, $x, $y, $dark) {
		$matrix[$y][$x] = $dark ? 1 : 0;
		$isFunction[$y][$x] = true;
	}

	/**
	 * Append the lowest $length bits of $value to the bit array (MSB first).
	 *
	 * @param array $bits
	 * @param int $value
	 * @param int $length
	 * @return void
	 */
	protected function _appendBits(&$bits, $value, $length) {
		for ($i = $length - 1; $i >= 0; $i--) {
			$bits[] = ($value >> $i) & 1;
		}
	}

	/**
	 * Initialize GF(256) lookup tables using primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
	 *
	 * @return void
	 */
	protected function _initGaloisField() {
		if (self::$_gfInitialized) {
			return;
		}

		$exp = array_fill(0, 512, 0);
		$log = array_fill(0, 256, 0);
		$val = 1;
		for ($i = 0; $i < 255; $i++) {
			$exp[$i] = $val;
			$log[$val] = $i;
			$val <<= 1;
			if ($val & 0x100) {
				$val ^= 0x11D;
			}
		}
		for ($i = 255; $i < 512; $i++) {
			$exp[$i] = $exp[$i - 255];
		}

		self::$_gfExp = $exp;
		self::$_gfLog = $log;
		self::$_gfInitialized = true;
	}

	/**
	 * Multiply two elements in GF(256).
	 *
	 * @param int $a
	 * @param int $b
	 * @return int
	 */
	protected function _gfMul($a, $b) {
		if ($a === 0 || $b === 0) {
			return 0;
		}
		return self::$_gfExp[self::$_gfLog[$a] + self::$_gfLog[$b]];
	}

	/**
	 * Compute the Reed-Solomon generator polynomial of degree $degree.
	 *
	 * @param int $degree
	 * @return array Coefficients (excluding leading 1)
	 */
	protected function _rsGeneratorPoly($degree) {
		$poly = array(1);
		for ($i = 0; $i < $degree; $i++) {
			$next = array_fill(0, count($poly) + 1, 0);
			$root = self::$_gfExp[$i];
			for ($j = 0; $j < count($poly); $j++) {
				$next[$j] ^= $poly[$j];
				$next[$j + 1] ^= $this->_gfMul($poly[$j], $root);
			}
			$poly = $next;
		}
		array_shift($poly); // Drop leading coefficient 1
		return $poly;
	}

	/**
	 * Compute Reed-Solomon error correction remainder for a data block.
	 *
	 * @param array $data
	 * @param array $generator
	 * @param int $degree
	 * @return array
	 */
	protected function _rsComputeRemainder($data, $generator, $degree) {
		$rem = array_fill(0, $degree, 0);
		foreach ($data as $byte) {
			$factor = $byte ^ array_shift($rem);
			$rem[] = 0;
			if ($factor !== 0) {
				for ($i = 0; $i < $degree; $i++) {
					$rem[$i] ^= $this->_gfMul($generator[$i], $factor);
				}
			}
		}
		return $rem;
	}
}
