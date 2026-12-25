/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.exporter.elf.debug.model;

import java.util.Objects;

/**
 * Primitive (base) type for DWARF: void, int, char, float, etc.
 */
public final class ProjectedBaseType implements ProjectedType {
	/**
	 * Standard primitive type codes matching DWARF DW_ATE_* encodings.
	 * Used for semantic identification and type categorization.
	 */
	public enum Encoding {
		VOID(0x0, "void"),
		ADDRESS(0x1, "address"),
		BOOLEAN(0x2, "boolean"),
		COMPLEX_FLOAT(0x3, "complex_float"),
		FLOAT(0x4, "float"),
		SIGNED(0x5, "signed"),
		SIGNED_CHAR(0x6, "signed_char"),
		UNSIGNED(0x7, "unsigned"),
		UNSIGNED_CHAR(0x8, "unsigned_char"),
		IMAGINARY_FLOAT(0x9, "imaginary_float"),
		;

		private final int value;
		private final String name;

		Encoding(int value, String name) {
			this.value = value;
			this.name = name;
		}

		public int getValue() {
			return value;
		}

		public String getName() {
			return name;
		}
	}

	private final String name;
	private final Encoding encoding;
	private final int byteSize;

	/**
	 * Create a base type with explicit encoding.
	 */
	public ProjectedBaseType(String name, Encoding encoding, int byteSize) {
		this.name = Objects.requireNonNull(name, "name cannot be null");
		this.encoding = Objects.requireNonNull(encoding, "encoding cannot be null");
		this.byteSize = byteSize;
	}

	@Override
	public String getDisplayName() {
		return name;
	}

	public String getName() {
		return name;
	}

	public Encoding getEncoding() {
		return encoding;
	}

	public int getByteSize() {
		return byteSize;
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (!(obj instanceof ProjectedBaseType other)) {
			return false;
		}
		return name.equals(other.name) && encoding == other.encoding &&
			byteSize == other.byteSize;
	}

	@Override
	public int hashCode() {
		return Objects.hash(name, encoding, byteSize);
	}

	@Override
	public String toString() {
		return String.format("ProjectedBaseType(%s, %s, %d)", name, encoding.name, byteSize);
	}
}
