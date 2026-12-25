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
package ghidra.app.util.exporter.elf.debug;

import java.io.IOException;

import ghidra.app.util.SymbolPreference;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import net.boricj.bft.elf.ElfFile;

/**
 * Provides debug sections for {@link ghidra.app.util.exporter.ElfRelocatableObjectExporter}
 * without coupling debug generation logic to the core exporter flow.
 */
public interface ElfDebugSectionProvider {
	/**
	 * Whether this provider can generate debug sections for the current program and output ELF.
	 */
	default boolean canGenerate(ElfFile elf, Program program) {
		return true;
	}

	/**
	 * Adds one or more debug sections directly to the target ELF.
	 */
	void addDebugSections(ElfFile elf, Program program, AddressSetView fileSet,
			SymbolPreference symbolNamePreference, TaskMonitor taskMonitor, MessageLog log)
			throws IOException;
}
