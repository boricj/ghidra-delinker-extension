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
 * Pointer type for DWARF: T*, T**, etc.
 * References the pointed-to type canonically.
 */
public final class ProjectedPointerType implements ProjectedType {
	private final ProjectedType pointeeType;
	private final int byteSize;

	/**
	 * Create a pointer type.
	 * 
	 * @param pointeeType the type being pointed to
	 * @param byteSize    size of the pointer itself (typically 4 or 8)
	 */
	public ProjectedPointerType(ProjectedType pointeeType, int byteSize) {
		this.pointeeType = Objects.requireNonNull(pointeeType, "pointeeType cannot be null");
		this.byteSize = byteSize;
	}

	@Override
	public String getDisplayName() {
		return pointeeType.getDisplayName() + "*";
	}

	public ProjectedType getPointeeType() {
		return pointeeType;
	}

	public int getByteSize() {
		return byteSize;
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (!(obj instanceof ProjectedPointerType other)) {
			return false;
		}
		return pointeeType.equals(other.pointeeType) && byteSize == other.byteSize;
	}

	@Override
	public int hashCode() {
		return Objects.hash(pointeeType, byteSize);
	}

	@Override
	public String toString() {
		return String.format("ProjectedPointerType(%s, %d)", pointeeType, byteSize);
	}
}
